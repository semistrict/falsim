//! Deterministic virtual coordinator endpoint (`http://falsim`, e.g. `10.0.0.254`)
//! built directly into the cluster's L2 virtual Ethernet switch.
//!
//! Exposes a zero-dependency, single-request HTTP/1.1 control plane over TCP
//! port 80 (plus ARP and ICMP Echo) so guest workloads in any language
//! (including non-root processes, `curl`, Python, Go, Java, Node, and browser
//! JS) can read metadata, annotate traces, change simulation state through
//! `/sim/<op>`, and fork the cluster through `/fork`. The switch parks requests
//! that need a simulator reply and replays the recorded `ControlRelease`.
//! Legacy recordings can also contain explicit `/barrier/<name>` requests.
//!
//! Because all replies and TCP state live deterministically inside
//! [`NetSwitchState`], cluster keyframes, snapshot restores, `falsim
//! replay`, `video`, and `pcap` reproduce every exchange bit-for-bit, and
//! partitions between peer nodes never block a node from reaching the
//! coordinator.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

/// Virtual MAC address of the switch-resident coordinator endpoint.
pub const CONTROL_MAC: [u8; 6] = [0x52, 0x54, 0x00, 0xfe, 0xfe, 0xfe];

/// Virtual TCP port served by the coordinator (`http://falsim`).
pub const CONTROL_PORT: u16 = 80;

/// Hostname injected into every guest's `/etc/hosts` pointing at `control_ip`.
pub const CONTROL_HOST: &str = "falsim";

/// Reserved internal barrier prefix emitted for `http://falsim/sim/<op>`
/// guest cluster-control RPCs.
pub const GUEST_CONTROL_BARRIER_PREFIX: &str = "__falsim_ctl:";

/// Reserved internal barrier name emitted for `POST http://falsim/fork`
/// whole-cluster snapshot and parallel CoW fan-out requests.
pub const GUEST_FORK_BARRIER_NAME: &str = "__falsim_fork";

/// Sentinel `InFlightFrame::src` value for frames originating from the switch's
/// virtual coordinator (never matches any node index in `blocked`).
pub const CONTROL_SRC_NODE: usize = usize::MAX;

const MAX_REQ_BYTES: usize = 64 * 1024;
pub const TCP_MSS: usize = 1460;

const ETH_TYPE_IPV4: u16 = 0x0800;
const ETH_TYPE_ARP: u16 = 0x0806;

const IP_PROTO_ICMP: u8 = 1;
const IP_PROTO_TCP: u8 = 6;

pub const TCP_FIN: u8 = 0x01;
pub const TCP_SYN: u8 = 0x02;
pub const TCP_RST: u8 = 0x04;
pub const TCP_PSH: u8 = 0x08;
pub const TCP_ACK: u8 = 0x10;

/// Legacy two-stage FDB-style BUGGIFY probabilities for HTTP `/buggify/`
/// replay compatibility (25% activate per site, 25% fire per call).
const DEFAULT_LEGACY_BUGGIFY_ACTIVATE_PPM: u32 = 250_000;
const DEFAULT_LEGACY_BUGGIFY_FIRE_PPM: u32 = 250_000;
const LEGACY_BUGGIFY_PPM_SCALE: u64 = 1_000_000;

/// Static per-node metadata returned by `GET http://falsim/meta`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlNodeMeta {
    pub name: String,
    pub ip: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub zone: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rack: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dc: Option<String>,
}

/// One deterministic signal or barrier arrival sent by a guest to `http://falsim`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlSignal {
    pub seq: u64,
    pub ns: u64,
    pub node: usize,
    pub name: String,
    pub payload: String,
    pub barrier: bool,
    pub conn_id: Option<u64>,
}

impl ControlSignal {
    pub fn is_recovery_event(&self) -> bool {
        !self.barrier && matches!(
            self.name.as_str(),
            "falsim.invoke" | "falsim.return" | "falsim.observe" | "falsim.owner" | "falsim.verified"
        )
    }

    // Keep the existing checkpoint schema and record the host's boot identity
    // before a later crash or replacement can change it.
    pub fn stamp_recovery(&mut self, boot_count: u32, incarnation: u32) {
        self.payload = format!(
            r#"{{"boot_count":{boot_count},"incarnation":{incarnation},"payload":"{}"}}"#,
            json_escape(&self.payload)
        );
    }
}

/// Connection 3-tuple identifying one guest TCP flow to `control_ip:80`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ControlConnKey {
    pub node: usize,
    pub src_ip: [u8; 4],
    pub src_port: u16,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
enum ControlConnState {
    Established,
    WaitingBarrier { name: String },
    Sending { fin_sent: bool },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct ControlConn {
    conn_id: u64,
    src_mac: [u8; 6],
    guest_seq: u32,
    ctrl_seq: u32,
    guest_wnd: u32,
    last_rx_ns: u64,
    continue_sent: bool,
    req_buf: Vec<u8>,
    tx_buf: Vec<u8>,
    tx_offset: usize,
    state: ControlConnState,
}

/// Serializable state of the virtual coordinator, captured inside
/// [`NetSwitchState`] so snapshots preserve in-flight barriers and whether
/// BUGGIFY is on. BUGGIFY's activations and the probes' counts are in each
/// node's coverage region ([`crate::coverage`]), with no HTTP at all.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlPlaneState {
    next_conn_id: u64,
    next_signal_seq: u64,
    next_ip_id: u16,
    conns: BTreeMap<ControlConnKey, ControlConn>,
    #[serde(default)]
    buggify_enabled: bool,
    /// Legacy HTTP BUGGIFY and probe state kept for deterministic replay of
    /// recordings taken before coverage regions existed.
    #[serde(default)]
    legacy_buggify_sites: BTreeMap<String, bool>,
    #[serde(default)]
    legacy_buggify_calls: BTreeMap<String, u64>,
    #[serde(default)]
    legacy_probes: BTreeMap<String, u64>,
    /// Out-of-band permanent node replacement incarnation counters (`node_idx ->
    /// incarnation`, omitted when 0), skipped from the v3..v14 bincode payload
    /// so legacy `.ckf` and saved cluster snapshots decode cleanly.
    #[serde(skip)]
    pub(crate) node_incarnations: BTreeMap<usize, u32>,
    /// Out-of-band set of `conn_id`s whose current in-flight request (`WaitingBarrier`
    /// or multi-segment `Sending`) opted into HTTP/1.1 `Connection: keep-alive`.
    /// Skipped from `ControlConn` bincode so v3..v17 layouts stay untouched;
    /// preserved in memory across checkpoints/forks and in `.ckf` v18 trailers.
    #[serde(skip)]
    pub(crate) keep_alive_conns: BTreeSet<u64>,
}

impl ControlPlaneState {
    /// Non-zero permanent replacement incarnations keyed by node index.
    pub fn node_incarnations(&self) -> &BTreeMap<usize, u32> {
        &self.node_incarnations
    }

    /// Replaces the out-of-band node incarnation map after decoding a versioned
    /// cluster envelope.
    pub fn set_node_incarnations(&mut self, incarnations: BTreeMap<usize, u32>) {
        self.node_incarnations = incarnations;
    }

    /// Updates a single node's permanent replacement incarnation counter.
    pub fn set_node_incarnation(&mut self, node: usize, incarnation: u32) {
        if incarnation == 0 {
            self.node_incarnations.remove(&node);
        } else {
            self.node_incarnations.insert(node, incarnation);
        }
    }

    /// Connection IDs with an in-flight keep-alive request (`WaitingBarrier` or
    /// multi-segment `Sending`).
    pub fn keep_alive_conns(&self) -> &BTreeSet<u64> {
        &self.keep_alive_conns
    }

    /// Returns whether `conn_id` matches a live open control connection.
    pub fn has_conn_id(&self, conn_id: u64) -> bool {
        self.conns.values().any(|c| c.conn_id == conn_id)
    }

    /// Replaces the out-of-band keep-alive connection set after decoding a
    /// versioned cluster keyframe.
    pub fn set_keep_alive_conns(&mut self, conns: BTreeSet<u64>) {
        self.keep_alive_conns = conns;
    }
}

/// Output produced by handling one guest frame or one host barrier release.
#[derive(Clone, Debug, Default)]
pub(crate) struct ControlOutput {
    /// Outbound frames `(deliver_base_ns, dst_node, raw_ethernet_frame)` to
    /// enqueue onto `NetSwitch::in_flight`.
    pub frames: Vec<(u64, usize, Vec<u8>)>,
    /// Newly emitted guest signals / barrier arrivals.
    pub signals: Vec<ControlSignal>,
    /// Number of waiting barrier connections released (for `release_barrier`).
    pub released: usize,
    /// Guest frames addressed to `CONTROL_MAC` on non-80 TCP ports when an
    /// ephemeral host TCP bridge (`falsim inspect`) is attached.
    pub host_rx: Vec<(u64, usize, Vec<u8>)>,
}

/// Switch-resident deterministic virtual coordinator (`http://falsim`).
#[derive(Clone, Debug)]
pub(crate) struct ControlPlane {
    pub(crate) recovery_at_ns: Option<u64>,
    ip: Option<[u8; 4]>,
    nodes: Vec<ControlNodeMeta>,
    buggify_seed: u64,
    buggify_activate_ppm: u32,
    buggify_fire_ppm: u32,
    host_bridge: bool,
    state: ControlPlaneState,
}

impl ControlPlane {
    pub(crate) fn new(
        ip: Option<[u8; 4]>,
        nodes: Vec<ControlNodeMeta>,
        buggify_enabled: bool,
        buggify_seed: u64,
    ) -> ControlPlane {
        ControlPlane {
            recovery_at_ns: None,
            ip,
            nodes,
            buggify_seed,
            buggify_activate_ppm: DEFAULT_LEGACY_BUGGIFY_ACTIVATE_PPM,
            buggify_fire_ppm: DEFAULT_LEGACY_BUGGIFY_FIRE_PPM,
            host_bridge: false,
            state: ControlPlaneState {
                buggify_enabled,
                ..ControlPlaneState::default()
            },
        }
    }

    pub(crate) fn restore(
        ip: Option<[u8; 4]>,
        nodes: Vec<ControlNodeMeta>,
        buggify_seed: u64,
        state: ControlPlaneState,
    ) -> ControlPlane {
        ControlPlane {
            recovery_at_ns: None,
            ip,
            nodes,
            buggify_seed,
            buggify_activate_ppm: DEFAULT_LEGACY_BUGGIFY_ACTIVATE_PPM,
            buggify_fire_ppm: DEFAULT_LEGACY_BUGGIFY_FIRE_PPM,
            host_bridge: false,
            state,
        }
    }

    pub(crate) fn ip(&self) -> Option<[u8; 4]> {
        self.ip
    }

    /// Reserves one monotonic sequence number in `ControlPlaneState` (used when
    /// a synthetic Antithesis lifecycle mark arrives so subsequent `POST /signal`
    /// acknowledgments stay strictly ahead of earlier marks in `/sim/signals`).
    pub(crate) fn bump_signal_seq(&mut self) -> u64 {
        self.state.next_signal_seq += 1;
        self.state.next_signal_seq
    }

    pub(crate) fn enable_host_bridge(&mut self, fallback_ip: [u8; 4]) {
        if self.ip.is_none() {
            self.ip = Some(fallback_ip);
        }
        self.host_bridge = true;
    }

    pub(crate) fn set_buggify(&mut self, enabled: bool) {
        self.state.buggify_enabled = enabled;
    }

    pub(crate) fn reseed_buggify(&mut self, seed: u64, enabled: bool) {
        self.buggify_seed = seed;
        self.state.buggify_enabled = enabled;
    }

    pub(crate) fn buggify_enabled(&self) -> bool {
        self.state.buggify_enabled
    }

    pub(crate) fn set_node_incarnation(&mut self, node: usize, incarnation: u32) {
        self.state.set_node_incarnation(node, incarnation);
    }

    pub(crate) fn node_incarnation(&self, node: usize) -> u32 {
        self.state
            .node_incarnations
            .get(&node)
            .copied()
            .unwrap_or(0)
    }

    pub(crate) fn legacy_buggify_sites(&self) -> &BTreeMap<String, bool> {
        &self.state.legacy_buggify_sites
    }

    pub(crate) fn legacy_probes(&self) -> &BTreeMap<String, u64> {
        &self.state.legacy_probes
    }

    pub(crate) fn snapshot(&self) -> ControlPlaneState {
        self.state.clone()
    }

    pub(crate) fn enabled(&self) -> bool {
        self.ip.is_some()
    }

    /// Drops any open connections owned by a crashed node so a rebooted guest
    /// starts with a clean slate.
    pub(crate) fn drop_node(&mut self, node: usize) {
        self.state.conns.retain(|k, _| k.node != node);
        self.state
            .keep_alive_conns
            .retain(|id| self.state.conns.values().any(|c| c.conn_id == *id));
    }

    /// Handles an inbound Ethernet frame from `src_node` at `now_ns`.
    /// Returns `ControlOutput` containing any reply frames and emitted signals.
    pub(crate) fn on_frame(&mut self, now_ns: u64, src_node: usize, frame: &[u8]) -> ControlOutput {
        let mut out = ControlOutput::default();
        let Some(ctrl_ip) = self.ip else {
            return out;
        };
        if frame.len() < 14 {
            return out;
        }
        let dst_mac: [u8; 6] = [frame[0], frame[1], frame[2], frame[3], frame[4], frame[5]];
        let src_mac: [u8; 6] = [frame[6], frame[7], frame[8], frame[9], frame[10], frame[11]];
        let ethertype = u16::from_be_bytes([frame[12], frame[13]]);

        if ethertype == ETH_TYPE_ARP {
            if let Some(reply) = handle_arp(ctrl_ip, src_mac, &frame[14..]) {
                out.frames.push((now_ns, src_node, reply));
            }
            return out;
        }

        if ethertype != ETH_TYPE_IPV4 || dst_mac != CONTROL_MAC {
            return out;
        }

        let ip = &frame[14..];
        if ip.len() < 20 || (ip[0] >> 4) != 4 {
            return out;
        }
        let ihl = ((ip[0] & 0x0f) as usize) * 4;
        let total_len = u16::from_be_bytes([ip[2], ip[3]]) as usize;
        if ihl < 20 || total_len < ihl || total_len > ip.len() {
            return out;
        }
        let dst_ip = [ip[16], ip[17], ip[18], ip[19]];
        if dst_ip != ctrl_ip {
            return out;
        }
        let src_ip = [ip[12], ip[13], ip[14], ip[15]];
        let proto = ip[9];
        let payload = &ip[ihl..total_len];

        match proto {
            IP_PROTO_ICMP => {
                if let Some(reply) = self.handle_icmp(ctrl_ip, src_mac, src_ip, payload) {
                    out.frames.push((now_ns, src_node, reply));
                }
            }
            IP_PROTO_TCP => {
                if self.host_bridge
                    && payload.len() >= 4
                    && u16::from_be_bytes([payload[2], payload[3]]) != CONTROL_PORT
                {
                    out.host_rx.push((now_ns, src_node, frame.to_vec()));
                } else {
                    self.handle_tcp(now_ns, src_node, ctrl_ip, src_mac, src_ip, payload, &mut out);
                }
            }
            _ => {}
        }
        out
    }

    pub(crate) fn waiting_for(&self, sig: &ControlSignal) -> bool {
        let Some(id) = sig.conn_id else { return false };
        self.state.conns.iter().any(|(k, c)| {
            k.node == sig.node && c.conn_id == id &&
                matches!(&c.state, ControlConnState::WaitingBarrier { name } if name == &sig.name)
        })
    }

    /// Returns deterministically sorted `(node_idx, barrier_name)` pairs for
    /// every guest connection currently parked on `http://falsim/barrier/<name>`.
    pub(crate) fn waiting_barriers(&self) -> Vec<(usize, String)> {
        let mut out: Vec<(usize, String)> = self
            .state
            .conns
            .iter()
            .filter_map(|(k, c)| match &c.state {
                ControlConnState::WaitingBarrier { name } => Some((k.node, name.clone())),
                _ => None,
            })
            .collect();
        out.sort();
        out
    }

    /// Releases all connections currently blocked on `/barrier/<name>` (optionally
    /// restricted to `target_node`), sending an HTTP/1.1 response with `status`
    /// and `body`.
    pub(crate) fn release_barrier(
        &mut self,
        now_ns: u64,
        name: &str,
        target_node: Option<usize>,
        status: u16,
        content_type: &str,
        body: &[u8],
    ) -> ControlOutput {
        let mut out = ControlOutput::default();
        let Some(ctrl_ip) = self.ip else {
            return out;
        };

        let matching_keys: Vec<ControlConnKey> = self
            .state
            .conns
            .iter()
            .filter_map(|(&k, c)| match &c.state {
                ControlConnState::WaitingBarrier { name: n }
                    if n == name && target_node.is_none_or(|t| t == k.node) =>
                {
                    Some(k)
                }
                _ => None,
            })
            .collect();

        for key in matching_keys {
            let mut frames_to_push = Vec::new();
            let base_ns;
            if let Some(conn) = self.state.conns.get_mut(&key) {
                let keep_alive = self.state.keep_alive_conns.contains(&conn.conn_id);
                let resp = format_http_response(status, content_type, body, keep_alive);
                base_ns = now_ns.max(conn.last_rx_ns);
                conn.tx_buf = resp;
                conn.tx_offset = 0;
                conn.state = ControlConnState::Sending { fin_sent: false };
                self.state.next_ip_id = self.state.next_ip_id.wrapping_add(1);
                let credit = conn.guest_wnd as usize;
                let done_keep_alive = flush_tx_segments_with_credit(
                    ctrl_ip,
                    key,
                    conn,
                    credit,
                    keep_alive,
                    &mut self.state.next_ip_id,
                    &mut frames_to_push,
                );
                if done_keep_alive {
                    self.state.keep_alive_conns.remove(&conn.conn_id);
                }
                out.released += 1;
                for frame in frames_to_push {
                    out.frames.push((base_ns, key.node, frame));
                }
            }
        }
        out
    }

    fn handle_icmp(
        &mut self,
        ctrl_ip: [u8; 4],
        src_mac: [u8; 6],
        src_ip: [u8; 4],
        icmp: &[u8],
    ) -> Option<Vec<u8>> {
        if icmp.len() < 8 || icmp[0] != 8 || icmp[1] != 0 {
            return None;
        }
        let mut reply_icmp = icmp.to_vec();
        reply_icmp[0] = 0; // Echo Reply
        reply_icmp[2] = 0;
        reply_icmp[3] = 0;
        let csum = ones_complement_checksum(&reply_icmp);
        reply_icmp[2..4].copy_from_slice(&csum.to_be_bytes());
        self.state.next_ip_id = self.state.next_ip_id.wrapping_add(1);
        Some(build_ipv4_frame(
            src_mac,
            CONTROL_MAC,
            ctrl_ip,
            src_ip,
            IP_PROTO_ICMP,
            self.state.next_ip_id,
            &reply_icmp,
        ))
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "internal TCP segment handler taking parsed Ethernet/IPv4 fields and output collector"
    )]
    fn handle_tcp(
        &mut self,
        now_ns: u64,
        src_node: usize,
        ctrl_ip: [u8; 4],
        src_mac: [u8; 6],
        src_ip: [u8; 4],
        tcp: &[u8],
        out: &mut ControlOutput,
    ) {
        if tcp.len() < 20 {
            return;
        }
        let src_port = u16::from_be_bytes([tcp[0], tcp[1]]);
        let dst_port = u16::from_be_bytes([tcp[2], tcp[3]]);
        let seq = u32::from_be_bytes([tcp[4], tcp[5], tcp[6], tcp[7]]);
        let ack = u32::from_be_bytes([tcp[8], tcp[9], tcp[10], tcp[11]]);
        let data_off = ((tcp[12] >> 4) as usize) * 4;
        let flags = tcp[13];
        let window = u32::from(u16::from_be_bytes([tcp[14], tcp[15]]));
        if data_off < 20 || data_off > tcp.len() {
            return;
        }
        let data = &tcp[data_off..];
        let key = ControlConnKey {
            node: src_node,
            src_ip,
            src_port,
        };

        if dst_port != CONTROL_PORT {
            // Connection refused on any port other than 80.
            if (flags & TCP_RST) == 0 {
                self.state.next_ip_id = self.state.next_ip_id.wrapping_add(1);
                let rst = build_tcp_frame(
                    src_mac,
                    ctrl_ip,
                    src_ip,
                    dst_port,
                    src_port,
                    0,
                    seq.wrapping_add(data.len() as u32 + u32::from((flags & TCP_SYN) != 0)),
                    TCP_RST | TCP_ACK,
                    0,
                    &[],
                    &[],
                    self.state.next_ip_id,
                );
                out.frames.push((now_ns, src_node, rst));
            }
            return;
        }

        if (flags & TCP_RST) != 0 {
            if let Some(removed) = self.state.conns.remove(&key) {
                self.state.keep_alive_conns.remove(&removed.conn_id);
            }
            return;
        }

        // New SYN handshake.
        if (flags & TCP_SYN) != 0 && (flags & TCP_ACK) == 0 {
            self.state.next_conn_id += 1;
            let conn_id = self.state.next_conn_id;
            let isn = 0x5257_0000u32.wrapping_add((conn_id as u32).wrapping_mul(0x0101_0101));
            let guest_seq = seq.wrapping_add(1);
            let conn = ControlConn {
                conn_id,
                src_mac,
                guest_seq,
                ctrl_seq: isn.wrapping_add(1),
                guest_wnd: window.max(TCP_MSS as u32),
                last_rx_ns: now_ns,
                continue_sent: false,
                req_buf: Vec::new(),
                tx_buf: Vec::new(),
                tx_offset: 0,
                state: ControlConnState::Established,
            };
            self.state.conns.insert(key, conn);
            self.state.next_ip_id = self.state.next_ip_id.wrapping_add(1);
            // Advertise MSS = 1460 (no WSCALE so Linux uses clean unscaled 16-bit windows).
            let mss_opt = [2u8, 4, (TCP_MSS >> 8) as u8, (TCP_MSS & 0xff) as u8];
            let syn_ack = build_tcp_frame(
                src_mac,
                ctrl_ip,
                src_ip,
                CONTROL_PORT,
                src_port,
                isn,
                guest_seq,
                TCP_SYN | TCP_ACK,
                65_535,
                &mss_opt,
                &[],
                self.state.next_ip_id,
            );
            out.frames.push((now_ns, src_node, syn_ack));
            return;
        }

        let Some(mut conn) = self.state.conns.remove(&key) else {
            return;
        };
        conn.src_mac = src_mac;
        conn.last_rx_ns = now_ns;
        conn.guest_wnd = window;

        let mut remove_conn = false;

        match conn.state.clone() {
            ControlConnState::Established => {
                if !data.is_empty() {
                    let mut overflowed = false;
                    if seq == conn.guest_seq {
                        let room = MAX_REQ_BYTES.saturating_sub(conn.req_buf.len());
                        let take = data.len().min(room);
                        overflowed = data.len() > room;
                        conn.req_buf.extend_from_slice(&data[..take]);
                        conn.guest_seq = conn.guest_seq.wrapping_add(data.len() as u32);
                    }
                    match try_parse_http_request(&conn.req_buf) {
                        ParseHttp::Incomplete { expect_continue } => {
                            if overflowed || conn.req_buf.len() >= MAX_REQ_BYTES {
                                self.state.keep_alive_conns.remove(&conn.conn_id);
                                conn.tx_buf = format_http_response(
                                    413,
                                    "application/json",
                                    br#"{"ok":false,"error":"request exceeds 64 KiB control buffer limit"}"#,
                                    false,
                                );
                                conn.tx_offset = 0;
                                conn.state = ControlConnState::Sending { fin_sent: false };
                                let credit = conn.guest_wnd as usize;
                                let mut frames = Vec::new();
                                flush_tx_segments_with_credit(
                                    ctrl_ip,
                                    key,
                                    &mut conn,
                                    credit,
                                    false,
                                    &mut self.state.next_ip_id,
                                    &mut frames,
                                );
                                for f in frames {
                                    out.frames.push((now_ns, src_node, f));
                                }
                            } else if expect_continue && !conn.continue_sent {
                                conn.continue_sent = true;
                                let cont = b"HTTP/1.1 100 Continue\r\n\r\n";
                                self.state.next_ip_id = self.state.next_ip_id.wrapping_add(1);
                                let f = build_tcp_frame(
                                    conn.src_mac,
                                    ctrl_ip,
                                    src_ip,
                                    CONTROL_PORT,
                                    src_port,
                                    conn.ctrl_seq,
                                    conn.guest_seq,
                                    TCP_PSH | TCP_ACK,
                                    65_535,
                                    &[],
                                    cont,
                                    self.state.next_ip_id,
                                );
                                conn.ctrl_seq = conn.ctrl_seq.wrapping_add(cont.len() as u32);
                                out.frames.push((now_ns, src_node, f));
                            } else {
                                self.state.next_ip_id = self.state.next_ip_id.wrapping_add(1);
                                let ack_f = build_tcp_frame(
                                    conn.src_mac,
                                    ctrl_ip,
                                    src_ip,
                                    CONTROL_PORT,
                                    src_port,
                                    conn.ctrl_seq,
                                    conn.guest_seq,
                                    TCP_ACK,
                                    65_535,
                                    &[],
                                    &[],
                                    self.state.next_ip_id,
                                );
                                out.frames.push((now_ns, src_node, ack_f));
                            }
                        }
                        ParseHttp::Complete(mut req) => {
                            let consumed = req.consumed;
                            conn.req_buf.drain(..consumed);
                            conn.continue_sent = false;
                            // Reject pipelined extra bytes by answering this
                            // request with `Connection: close` so the client
                            // retries on a fresh connection rather than hanging.
                            if !conn.req_buf.is_empty() {
                                req.keep_alive = false;
                            }
                            if req.keep_alive {
                                self.state.keep_alive_conns.insert(conn.conn_id);
                            } else {
                                self.state.keep_alive_conns.remove(&conn.conn_id);
                            }
                            self.dispatch_http(now_ns, src_node, ctrl_ip, key, &mut conn, req, out);
                        }
                        ParseHttp::TooLarge => {
                            self.state.keep_alive_conns.remove(&conn.conn_id);
                            conn.tx_buf = format_http_response(
                                413,
                                "application/json",
                                br#"{"ok":false,"error":"request exceeds 64 KiB control buffer limit"}"#,
                                false,
                            );
                            conn.tx_offset = 0;
                            conn.state = ControlConnState::Sending { fin_sent: false };
                            let credit = conn.guest_wnd as usize;
                            let mut frames = Vec::new();
                            flush_tx_segments_with_credit(
                                ctrl_ip,
                                key,
                                &mut conn,
                                credit,
                                false,
                                &mut self.state.next_ip_id,
                                &mut frames,
                            );
                            for f in frames {
                                out.frames.push((now_ns, src_node, f));
                            }
                        }
                        ParseHttp::Invalid => {
                            self.state.keep_alive_conns.remove(&conn.conn_id);
                            conn.tx_buf = format_http_response(
                                400,
                                "application/json",
                                br#"{"error":"bad request"}"#,
                                false,
                            );
                            conn.tx_offset = 0;
                            conn.state = ControlConnState::Sending { fin_sent: false };
                            let credit = conn.guest_wnd as usize;
                            let mut frames = Vec::new();
                            flush_tx_segments_with_credit(
                                ctrl_ip,
                                key,
                                &mut conn,
                                credit,
                                false,
                                &mut self.state.next_ip_id,
                                &mut frames,
                            );
                            for f in frames {
                                out.frames.push((now_ns, src_node, f));
                            }
                        }
                    }
                }
                if (flags & TCP_FIN) != 0 {
                    conn.guest_seq = conn.guest_seq.wrapping_add(1);
                    self.state.next_ip_id = self.state.next_ip_id.wrapping_add(1);
                    let idle_close = matches!(conn.state, ControlConnState::Established);
                    let fin_flags = if idle_close {
                        TCP_FIN | TCP_ACK
                    } else {
                        TCP_ACK
                    };
                    let ack_f = build_tcp_frame(
                        conn.src_mac,
                        ctrl_ip,
                        src_ip,
                        CONTROL_PORT,
                        src_port,
                        conn.ctrl_seq,
                        conn.guest_seq,
                        fin_flags,
                        65_535,
                        &[],
                        &[],
                        self.state.next_ip_id,
                    );
                    if idle_close {
                        conn.ctrl_seq = conn.ctrl_seq.wrapping_add(1);
                        self.state.keep_alive_conns.remove(&conn.conn_id);
                        remove_conn = true;
                    }
                    out.frames.push((now_ns, src_node, ack_f));
                }
            }
            ControlConnState::WaitingBarrier { .. } => {
                if (flags & TCP_FIN) != 0 {
                    // Half-close from guest (e.g. `printf ... | nc falsim 80`
                    // closing stdin via shutdown(SHUT_WR) while still reading
                    // the HTTP response): ACK the FIN, drop keep-alive so the
                    // eventual reply closes cleanly, and keep the barrier open
                    // until `release_barrier` sends the HTTP response.
                    self.state.keep_alive_conns.remove(&conn.conn_id);
                    if seq == conn.guest_seq {
                        conn.guest_seq = conn.guest_seq.wrapping_add(1);
                    }
                    self.state.next_ip_id = self.state.next_ip_id.wrapping_add(1);
                    let ack = build_tcp_frame(
                        conn.src_mac,
                        ctrl_ip,
                        src_ip,
                        CONTROL_PORT,
                        src_port,
                        conn.ctrl_seq,
                        conn.guest_seq,
                        TCP_ACK,
                        65_535,
                        &[],
                        &[],
                        self.state.next_ip_id,
                    );
                    out.frames.push((now_ns, src_node, ack));
                }
            }
            ControlConnState::Sending { fin_sent } => {
                // Virtual coordinator frames bypass link drop/jitter in NetSwitch,
                // and every segment strictly stays within the guest's advertised
                // receive window (`credit = guest_wnd - in_flight`), so all sender
                // state lives in `ControlConn` and survives snapshot/fork restores
                // bit-for-bit with zero out-of-band tracker state.
                let keep_alive = self.state.keep_alive_conns.contains(&conn.conn_id);
                if !fin_sent && conn.tx_offset < conn.tx_buf.len() && (flags & TCP_ACK) != 0 {
                    let tx_base_seq = conn.ctrl_seq.wrapping_sub(conn.tx_offset as u32);
                    let acked_rel = ack.wrapping_sub(tx_base_seq) as usize;
                    if acked_rel <= conn.tx_offset {
                        let in_flight = conn.tx_offset.saturating_sub(acked_rel);
                        let credit = (conn.guest_wnd as usize).saturating_sub(in_flight);
                        if credit > 0 {
                            let mut frames = Vec::new();
                            let done_keep_alive = flush_tx_segments_with_credit(
                                ctrl_ip,
                                key,
                                &mut conn,
                                credit,
                                keep_alive,
                                &mut self.state.next_ip_id,
                                &mut frames,
                            );
                            if done_keep_alive {
                                self.state.keep_alive_conns.remove(&conn.conn_id);
                            }
                            for f in frames {
                                out.frames.push((now_ns, src_node, f));
                            }
                        }
                    }
                }
                if (flags & TCP_FIN) != 0 {
                    self.state.keep_alive_conns.remove(&conn.conn_id);
                    conn.guest_seq = conn.guest_seq.wrapping_add(1);
                    self.state.next_ip_id = self.state.next_ip_id.wrapping_add(1);
                    let close_idle = matches!(conn.state, ControlConnState::Established);
                    let fin_flags = if close_idle {
                        TCP_FIN | TCP_ACK
                    } else {
                        TCP_ACK
                    };
                    let ack_f = build_tcp_frame(
                        conn.src_mac,
                        ctrl_ip,
                        src_ip,
                        CONTROL_PORT,
                        src_port,
                        conn.ctrl_seq,
                        conn.guest_seq,
                        fin_flags,
                        65_535,
                        &[],
                        &[],
                        self.state.next_ip_id,
                    );
                    if close_idle {
                        conn.ctrl_seq = conn.ctrl_seq.wrapping_add(1);
                        remove_conn = true;
                    }
                    out.frames.push((now_ns, src_node, ack_f));
                    if matches!(conn.state, ControlConnState::Sending { fin_sent: true }) {
                        remove_conn = true;
                    }
                }
            }
        }

        if remove_conn {
            self.state.keep_alive_conns.remove(&conn.conn_id);
        } else {
            self.state.conns.insert(key, conn);
        }
    }

    fn route_http(
        &mut self,
        now_ns: u64,
        src_node: usize,
        ctrl_ip: [u8; 4],
        conn_id: u64,
        req: &HttpRequest,
        out: &mut ControlOutput,
    ) -> HttpAction {
        let path_only = req.path.split('?').next().unwrap_or(&req.path);
        let payload_str = String::from_utf8_lossy(&req.body).into_owned();

        if path_only == "/recovery" && let Some(start) = self.recovery_at_ns {
            let body = format!(r#"{{"at_ns":{start},"now_ns":{now_ns},"ready":{}}}"#, now_ns >= start);
            return HttpAction::Respond(format_http_response(
                200,
                "application/json",
                body.as_bytes(),
                req.keep_alive,
            ));
        }

        if path_only == "/meta" || path_only == "/meta/" {
            let body = self.format_meta_json(src_node, ctrl_ip);
            return HttpAction::Respond(format_http_response(
                200,
                "application/json",
                body.as_bytes(),
                req.keep_alive,
            ));
        }

        if let Some(raw_name) = path_only.strip_prefix("/signal/") {
            let name = percent_decode(raw_name.trim_end_matches('/'));
            if !name.is_empty() {
                self.state.next_signal_seq += 1;
                let seq = self.state.next_signal_seq;
                out.signals.push(ControlSignal {
                    seq,
                    ns: now_ns,
                    node: src_node,
                    name: name.clone(),
                    payload: payload_str,
                    barrier: false,
                    conn_id: None,
                });
                let body = format!(
                    r#"{{"ok":true,"seq":{seq},"name":"{}","ns":{now_ns}}}"#,
                    json_escape(&name)
                );
                return HttpAction::Respond(format_http_response(
                    200,
                    "application/json",
                    body.as_bytes(),
                    req.keep_alive,
                ));
            }
        }

        if path_only == "/fork" || path_only == "/fork/" {
            self.state.next_signal_seq += 1;
            let seq = self.state.next_signal_seq;
            let name = format!("{GUEST_FORK_BARRIER_NAME}:{seq}");
            out.signals.push(ControlSignal {
                seq,
                ns: now_ns,
                node: src_node,
                name: name.clone(),
                payload: payload_str,
                barrier: true,
                conn_id: Some(conn_id),
            });
            return HttpAction::WaitBarrier { name };
        }

        if let Some(raw_op) = path_only.strip_prefix("/sim/") {
            let op = percent_decode(raw_op.trim_end_matches('/'));
            if !op.is_empty() {
                self.state.next_signal_seq += 1;
                let seq = self.state.next_signal_seq;
                let name = format!("{GUEST_CONTROL_BARRIER_PREFIX}{seq}:{op}");
                out.signals.push(ControlSignal {
                    seq,
                    ns: now_ns,
                    node: src_node,
                    name: name.clone(),
                    payload: payload_str,
                    barrier: true,
                    conn_id: Some(conn_id),
                });
                return HttpAction::WaitBarrier { name };
            }
        }

        if let Some(raw_name) = path_only.strip_prefix("/barrier/") {
            let name = percent_decode(raw_name.trim_end_matches('/'));
            if !name.is_empty() {
                self.state.next_signal_seq += 1;
                let seq = self.state.next_signal_seq;
                out.signals.push(ControlSignal {
                    seq,
                    ns: now_ns,
                    node: src_node,
                    name: name.clone(),
                    payload: payload_str,
                    barrier: true,
                    conn_id: Some(conn_id),
                });
                return HttpAction::WaitBarrier { name };
            }
        }

        if let Some(raw_name) = path_only.strip_prefix("/buggify/") {
            let name = percent_decode(raw_name.trim_end_matches('/'));
            if !name.is_empty() {
                let fire_ppm = parse_query_probability_ppm(&req.path)
                    .unwrap_or(self.buggify_fire_ppm);
                let (activated, fire) = self.eval_buggify(&name, fire_ppm);
                let body = format!(
                    r#"{{"fire":{fire},"activated":{activated},"enabled":{},"name":"{}"}}"#,
                    self.state.buggify_enabled,
                    json_escape(&name),
                );
                return HttpAction::Respond(format_http_response(
                    200,
                    "application/json",
                    body.as_bytes(),
                    req.keep_alive,
                ));
            }
        }

        if let Some(raw_name) = path_only.strip_prefix("/probe/") {
            let name = percent_decode(raw_name.trim_end_matches('/'));
            if !name.is_empty() {
                let entry = self.state.legacy_probes.entry(name.clone()).or_insert(0);
                *entry = entry.saturating_add(1);
                let count = *entry;
                let body = format!(
                    r#"{{"ok":true,"name":"{}","count":{count}}}"#,
                    json_escape(&name)
                );
                return HttpAction::Respond(format_http_response(
                    200,
                    "application/json",
                    body.as_bytes(),
                    req.keep_alive,
                ));
            }
        }

        HttpAction::Respond(format_http_response(
            404,
            "application/json",
            br#"{"error":"not found"}"#,
            req.keep_alive,
        ))
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "internal HTTP route dispatcher on virtual control plane"
    )]
    fn dispatch_http(
        &mut self,
        now_ns: u64,
        src_node: usize,
        ctrl_ip: [u8; 4],
        key: ControlConnKey,
        conn: &mut ControlConn,
        req: HttpRequest,
        out: &mut ControlOutput,
    ) {
        let keep_alive = req.keep_alive;
        match self.route_http(now_ns, src_node, ctrl_ip, conn.conn_id, &req, out) {
            HttpAction::Respond(resp) => {
                conn.tx_buf = resp;
                conn.tx_offset = 0;
                conn.state = ControlConnState::Sending { fin_sent: false };
                let credit = conn.guest_wnd as usize;
                let mut frames = Vec::new();
                let done_keep_alive = flush_tx_segments_with_credit(
                    ctrl_ip,
                    key,
                    conn,
                    credit,
                    keep_alive,
                    &mut self.state.next_ip_id,
                    &mut frames,
                );
                if done_keep_alive {
                    self.state.keep_alive_conns.remove(&conn.conn_id);
                }
                for f in frames {
                    out.frames.push((now_ns, src_node, f));
                }
            }
            HttpAction::WaitBarrier { name } => {
                conn.state = ControlConnState::WaitingBarrier { name };
                // Acknowledge the HTTP request bytes without sending a response yet,
                // so the guest blocks cleanly until `FaultKind::ControlRelease` arrives.
                self.state.next_ip_id = self.state.next_ip_id.wrapping_add(1);
                let ack_f = build_tcp_frame(
                    conn.src_mac,
                    ctrl_ip,
                    key.src_ip,
                    CONTROL_PORT,
                    key.src_port,
                    conn.ctrl_seq,
                    conn.guest_seq,
                    TCP_ACK,
                    65_535,
                    &[],
                    &[],
                    self.state.next_ip_id,
                );
                out.frames.push((now_ns, src_node, ack_f));
            }
        }
    }

    fn eval_buggify(&mut self, name: &str, fire_ppm: u32) -> (bool, bool) {
        if !self.state.buggify_enabled {
            return (false, false);
        }
        let seed = self.buggify_seed;
        let activate_ppm = self.buggify_activate_ppm;
        let activated = *self
            .state
            .legacy_buggify_sites
            .entry(name.to_string())
            .or_insert_with(|| {
                let draw = (buggify_hash(seed, name, 0) % LEGACY_BUGGIFY_PPM_SCALE) as u32;
                draw < activate_ppm
            });
        if !activated {
            return (false, false);
        }
        let calls = self
            .state
            .legacy_buggify_calls
            .entry(name.to_string())
            .or_insert(0);
        *calls = calls.wrapping_add(1);
        let draw = (buggify_hash(seed, name, *calls) % LEGACY_BUGGIFY_PPM_SCALE) as u32;
        (true, draw < fire_ppm)
    }

    fn format_meta_json(&self, src_node: usize, ctrl_ip: [u8; 4]) -> String {
        let ctrl_ip_str = format!("{}.{}.{}.{}", ctrl_ip[0], ctrl_ip[1], ctrl_ip[2], ctrl_ip[3]);
        let node = self.nodes.get(src_node);
        let node_name = node.map_or("", |m| m.name.as_str());
        let node_ip = node.map_or("", |m| m.ip.as_str());
        let mut peers = String::from("[");
        for (i, n) in self.nodes.iter().enumerate() {
            if i > 0 {
                peers.push(',');
            }
            peers.push_str(&format_node_meta_obj(n, self.node_incarnation(i)));
        }
        peers.push(']');
        let mut out = format!(
            r#"{{"node":"{}","ip":"{}","control_ip":"{}","buggify":{}"#,
            json_escape(node_name),
            json_escape(node_ip),
            ctrl_ip_str,
            self.state.buggify_enabled,
        );
        let src_incarnation = self.node_incarnation(src_node);
        if src_incarnation > 0 {
            out.push_str(&format!(r#","incarnation":{src_incarnation}"#));
        }
        if let Some(m) = node {
            if let Some(z) = &m.zone {
                out.push_str(&format!(r#","zone":"{}""#, json_escape(z)));
            }
            if let Some(r) = &m.rack {
                out.push_str(&format!(r#","rack":"{}""#, json_escape(r)));
            }
            if let Some(d) = &m.dc {
                out.push_str(&format!(r#","dc":"{}""#, json_escape(d)));
            }
        }
        out.push_str(&format!(r#","nodes":{peers}}}"#));
        out
    }
}

fn format_node_meta_obj(n: &ControlNodeMeta, incarnation: u32) -> String {
    let mut s = format!(
        r#"{{"name":"{}","ip":"{}""#,
        json_escape(&n.name),
        json_escape(&n.ip)
    );
    if incarnation > 0 {
        s.push_str(&format!(r#","incarnation":{incarnation}"#));
    }
    if let Some(z) = &n.zone {
        s.push_str(&format!(r#","zone":"{}""#, json_escape(z)));
    }
    if let Some(r) = &n.rack {
        s.push_str(&format!(r#","rack":"{}""#, json_escape(r)));
    }
    if let Some(d) = &n.dc {
        s.push_str(&format!(r#","dc":"{}""#, json_escape(d)));
    }
    s.push('}');
    s
}

fn parse_query_probability_ppm(path: &str) -> Option<u32> {
    let query = path.split_once('?')?.1;
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=')
            && k == "p"
            && let Ok(p) = v.parse::<f64>()
            && p.is_finite()
        {
            let clamped = p.clamp(0.0, 1.0);
            return Some((clamped * LEGACY_BUGGIFY_PPM_SCALE as f64).round() as u32);
        }
    }
    None
}

fn buggify_hash(seed: u64, name: &str, call: u64) -> u64 {
    let mut h = seed ^ 0xcbf2_9ce4_8422_2325u64;
    for b in name.as_bytes() {
        h ^= u64::from(*b);
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h ^= call.wrapping_mul(0x9e37_79b9_7f4a_7c15);
    h = (h ^ (h >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    h = (h ^ (h >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    h ^ (h >> 31)
}

enum HttpAction {
    Respond(Vec<u8>),
    WaitBarrier { name: String },
}

struct HttpRequest {
    path: String,
    body: Vec<u8>,
    consumed: usize,
    keep_alive: bool,
}

enum ParseHttp {
    Incomplete { expect_continue: bool },
    Complete(HttpRequest),
    TooLarge,
    Invalid,
}

fn try_parse_http_request(buf: &[u8]) -> ParseHttp {
    let Some(hdr_end) = buf.windows(4).position(|w| w == b"\r\n\r\n") else {
        return ParseHttp::Incomplete {
            expect_continue: false,
        };
    };
    let head = match std::str::from_utf8(&buf[..hdr_end]) {
        Ok(s) => s,
        Err(_) => return ParseHttp::Invalid,
    };
    let mut lines = head.split("\r\n");
    let Some(req_line) = lines.next() else {
        return ParseHttp::Invalid;
    };
    let mut parts = req_line.split_whitespace();
    let Some(_method) = parts.next() else {
        return ParseHttp::Invalid;
    };
    let Some(target) = parts.next() else {
        return ParseHttp::Invalid;
    };

    let mut content_len: usize = 0;
    let mut expect_continue = false;
    let mut saw_keep_alive = false;
    let mut saw_close = false;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim();
            let val = v.trim();
            if key.eq_ignore_ascii_case("content-length") {
                content_len = match val.parse::<usize>() {
                    Ok(n) if n <= MAX_REQ_BYTES => n,
                    Ok(_) => return ParseHttp::TooLarge,
                    Err(_) => return ParseHttp::Invalid,
                };
            } else if key.eq_ignore_ascii_case("expect")
                && val.to_ascii_lowercase().contains("100-continue")
            {
                expect_continue = true;
            } else if key.eq_ignore_ascii_case("connection") {
                for token in val.split(',') {
                    let t = token.trim();
                    if t.eq_ignore_ascii_case("keep-alive") {
                        saw_keep_alive = true;
                    } else if t.eq_ignore_ascii_case("close") {
                        saw_close = true;
                    }
                }
            }
        }
    }

    let body_start = hdr_end + 4;
    if body_start.saturating_add(content_len) > MAX_REQ_BYTES {
        return ParseHttp::TooLarge;
    }
    if buf.len() < body_start + content_len {
        return ParseHttp::Incomplete { expect_continue };
    }
    ParseHttp::Complete(HttpRequest {
        path: target.to_string(),
        body: buf[body_start..body_start + content_len].to_vec(),
        consumed: body_start + content_len,
        keep_alive: saw_keep_alive && !saw_close,
    })
}

fn format_http_response(
    status: u16,
    content_type: &str,
    body: &[u8],
    keep_alive: bool,
) -> Vec<u8> {
    let reason = match status {
        200 => "OK",
        201 => "Created",
        204 => "No Content",
        400 => "Bad Request",
        404 => "Not Found",
        409 => "Conflict",
        413 => "Payload Too Large",
        500 => "Internal Server Error",
        _ => "OK",
    };
    let conn_hdr = if keep_alive { "keep-alive" } else { "close" };
    let header = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: {conn_hdr}\r\n\r\n",
        body.len()
    );
    let mut resp = Vec::with_capacity(header.len() + body.len());
    resp.extend_from_slice(header.as_bytes());
    resp.extend_from_slice(body);
    resp
}

/// Flushes outbound HTTP response segments up to `credit`. Returns `true` when
/// a `keep_alive` response has finished sending all bytes and returned the
/// connection to [`ControlConnState::Established`].
fn flush_tx_segments_with_credit(
    ctrl_ip: [u8; 4],
    key: ControlConnKey,
    conn: &mut ControlConn,
    credit: usize,
    keep_alive: bool,
    ip_id: &mut u16,
    out: &mut Vec<Vec<u8>>,
) -> bool {
    // Cap burst to remaining guest receive credit (and at most 16 MSS segments
    // per ACK so we never overflow the guest's 64-slot paravirtual RX ring).
    let max_burst = credit.min(16 * TCP_MSS);
    let mut sent = 0usize;
    let mut finished_keep_alive = false;
    while conn.tx_offset < conn.tx_buf.len() && sent < max_burst {
        let rem = conn.tx_buf.len() - conn.tx_offset;
        let chunk_len = rem.min(TCP_MSS).min(max_burst - sent);
        let chunk = &conn.tx_buf[conn.tx_offset..conn.tx_offset + chunk_len];
        let is_last = conn.tx_offset + chunk_len == conn.tx_buf.len();
        let mut flags = TCP_PSH | TCP_ACK;
        let send_fin = is_last && !keep_alive;
        if send_fin {
            flags |= TCP_FIN;
        }
        *ip_id = ip_id.wrapping_add(1);
        let frame = build_tcp_frame(
            conn.src_mac,
            ctrl_ip,
            key.src_ip,
            CONTROL_PORT,
            key.src_port,
            conn.ctrl_seq,
            conn.guest_seq,
            flags,
            65_535,
            &[],
            chunk,
            *ip_id,
        );
        conn.ctrl_seq = conn
            .ctrl_seq
            .wrapping_add(chunk_len as u32 + u32::from(send_fin));
        conn.tx_offset += chunk_len;
        sent += chunk_len;
        if is_last {
            if keep_alive {
                conn.tx_buf.clear();
                conn.tx_offset = 0;
                conn.state = ControlConnState::Established;
                finished_keep_alive = true;
            } else {
                conn.state = ControlConnState::Sending { fin_sent: true };
            }
        }
        out.push(frame);
    }
    if conn.tx_buf.is_empty() && matches!(conn.state, ControlConnState::Sending { fin_sent: false }) {
        if keep_alive {
            conn.state = ControlConnState::Established;
            finished_keep_alive = true;
        } else {
            *ip_id = ip_id.wrapping_add(1);
            let frame = build_tcp_frame(
                conn.src_mac,
                ctrl_ip,
                key.src_ip,
                CONTROL_PORT,
                key.src_port,
                conn.ctrl_seq,
                conn.guest_seq,
                TCP_FIN | TCP_ACK,
                65_535,
                &[],
                &[],
                *ip_id,
            );
            conn.ctrl_seq = conn.ctrl_seq.wrapping_add(1);
            conn.state = ControlConnState::Sending { fin_sent: true };
            out.push(frame);
        }
    }
    finished_keep_alive
}

fn handle_arp(ctrl_ip: [u8; 4], src_mac: [u8; 6], arp: &[u8]) -> Option<Vec<u8>> {
    if arp.len() < 28 {
        return None;
    }
    let htype = u16::from_be_bytes([arp[0], arp[1]]);
    let ptype = u16::from_be_bytes([arp[2], arp[3]]);
    let hlen = arp[4];
    let plen = arp[5];
    let oper = u16::from_be_bytes([arp[6], arp[7]]);
    if htype != 1 || ptype != ETH_TYPE_IPV4 || hlen != 6 || plen != 4 || oper != 1 {
        return None;
    }
    let tpa = [arp[24], arp[25], arp[26], arp[27]];
    if tpa != ctrl_ip {
        return None;
    }
    let spa = [arp[14], arp[15], arp[16], arp[17]];
    let mut frame = Vec::with_capacity(42);
    frame.extend_from_slice(&src_mac);
    frame.extend_from_slice(&CONTROL_MAC);
    frame.extend_from_slice(&ETH_TYPE_ARP.to_be_bytes());
    frame.extend_from_slice(&1u16.to_be_bytes()); // Ethernet
    frame.extend_from_slice(&ETH_TYPE_IPV4.to_be_bytes()); // IPv4
    frame.push(6);
    frame.push(4);
    frame.extend_from_slice(&2u16.to_be_bytes()); // ARP Reply
    frame.extend_from_slice(&CONTROL_MAC);
    frame.extend_from_slice(&ctrl_ip);
    frame.extend_from_slice(&src_mac);
    frame.extend_from_slice(&spa);
    Some(frame)
}

fn build_ipv4_frame(
    dst_mac: [u8; 6],
    src_mac: [u8; 6],
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    proto: u8,
    ip_id: u16,
    payload: &[u8],
) -> Vec<u8> {
    let total_len = (20 + payload.len()) as u16;
    let mut hdr = [0u8; 20];
    hdr[0] = 0x45; // IPv4, IHL=5
    hdr[2..4].copy_from_slice(&total_len.to_be_bytes());
    hdr[4..6].copy_from_slice(&ip_id.to_be_bytes());
    hdr[6..8].copy_from_slice(&0x4000u16.to_be_bytes()); // Don't Fragment
    hdr[8] = 64; // TTL
    hdr[9] = proto;
    hdr[12..16].copy_from_slice(&src_ip);
    hdr[16..20].copy_from_slice(&dst_ip);
    let csum = ones_complement_checksum(&hdr);
    hdr[10..12].copy_from_slice(&csum.to_be_bytes());

    let mut frame = Vec::with_capacity(14 + 20 + payload.len());
    frame.extend_from_slice(&dst_mac);
    frame.extend_from_slice(&src_mac);
    frame.extend_from_slice(&ETH_TYPE_IPV4.to_be_bytes());
    frame.extend_from_slice(&hdr);
    frame.extend_from_slice(payload);
    frame
}

#[allow(
    clippy::too_many_arguments,
    reason = "packet builder taking standard Ethernet/IPv4/TCP header fields"
)]
pub fn build_tcp_frame(
    dst_mac: [u8; 6],
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    src_port: u16,
    dst_port: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    window: u16,
    options: &[u8],
    payload: &[u8],
    ip_id: u16,
) -> Vec<u8> {
    let opt_padded = (options.len() + 3) & !3;
    let hdr_len = 20 + opt_padded;
    let mut tcp = vec![0u8; hdr_len + payload.len()];
    tcp[0..2].copy_from_slice(&src_port.to_be_bytes());
    tcp[2..4].copy_from_slice(&dst_port.to_be_bytes());
    tcp[4..8].copy_from_slice(&seq.to_be_bytes());
    tcp[8..12].copy_from_slice(&ack.to_be_bytes());
    tcp[12] = ((hdr_len / 4) as u8) << 4;
    tcp[13] = flags;
    tcp[14..16].copy_from_slice(&window.to_be_bytes());
    tcp[20..20 + options.len()].copy_from_slice(options);
    tcp[hdr_len..].copy_from_slice(payload);

    let csum = tcp_checksum(src_ip, dst_ip, &tcp);
    tcp[16..18].copy_from_slice(&csum.to_be_bytes());
    build_ipv4_frame(dst_mac, CONTROL_MAC, src_ip, dst_ip, IP_PROTO_TCP, ip_id, &tcp)
}

fn ones_complement_checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut i = 0;
    while i + 1 < data.len() {
        sum += u32::from(u16::from_be_bytes([data[i], data[i + 1]]));
        i += 2;
    }
    if i < data.len() {
        sum += u32::from(data[i]) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn tcp_checksum(src_ip: [u8; 4], dst_ip: [u8; 4], tcp: &[u8]) -> u16 {
    let mut pseudo = [0u8; 12];
    pseudo[0..4].copy_from_slice(&src_ip);
    pseudo[4..8].copy_from_slice(&dst_ip);
    pseudo[9] = IP_PROTO_TCP;
    pseudo[10..12].copy_from_slice(&(tcp.len() as u16).to_be_bytes());

    let mut sum: u32 = 0;
    for chunk in pseudo.as_chunks::<2>().0 {
        sum += u32::from(u16::from_be_bytes(*chunk));
    }
    let mut i = 0;
    while i + 1 < tcp.len() {
        sum += u32::from(u16::from_be_bytes([tcp[i], tcp[i + 1]]));
        i += 2;
    }
    if i < tcp.len() {
        sum += u32::from(tcp[i]) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    #[allow(
        clippy::too_many_arguments,
        reason = "test helper building a raw guest TCP segment"
    )]
    fn guest_tcp(
        src_mac: [u8; 6],
        src_ip: [u8; 4],
        dst_ip: [u8; 4],
        src_port: u16,
        seq: u32,
        ack: u32,
        flags: u8,
        payload: &[u8],
    ) -> Vec<u8> {
        let mut tcp = vec![0u8; 20 + payload.len()];
        tcp[0..2].copy_from_slice(&src_port.to_be_bytes());
        tcp[2..4].copy_from_slice(&CONTROL_PORT.to_be_bytes());
        tcp[4..8].copy_from_slice(&seq.to_be_bytes());
        tcp[8..12].copy_from_slice(&ack.to_be_bytes());
        tcp[12] = 5 << 4;
        tcp[13] = flags;
        tcp[14..16].copy_from_slice(&65_535u16.to_be_bytes());
        tcp[20..].copy_from_slice(payload);
        let csum = tcp_checksum(src_ip, dst_ip, &tcp);
        tcp[16..18].copy_from_slice(&csum.to_be_bytes());
        build_ipv4_frame(CONTROL_MAC, src_mac, src_ip, dst_ip, IP_PROTO_TCP, 1, &tcp)
    }

    fn tcp_payload_from_frame(frame: &[u8]) -> (&[u8], u8, u32) {
        let ip = &frame[14..];
        let ihl = ((ip[0] & 0x0f) as usize) * 4;
        let tcp = &ip[ihl..];
        let off = ((tcp[12] >> 4) as usize) * 4;
        let flags = tcp[13];
        let seq = u32::from_be_bytes([tcp[4], tcp[5], tcp[6], tcp[7]]);
        (&tcp[off..], flags, seq)
    }

    #[test]
    fn arp_signal_barrier_release_and_snapshot_roundtrip() {
        let ctrl_ip = [10, 0, 0, 254];
        let guest_ip = [10, 0, 0, 1];
        let guest_mac = [0x52, 0x54, 0x00, 0x00, 0x00, 0x01];
        let nodes = vec![ControlNodeMeta {
            name: "n1".into(),
            ip: "10.0.0.1".into(),
            zone: Some("az-1".into()),
            rack: Some("r1".into()),
            dc: Some("us-east".into()),
        }];
        let mut cp = ControlPlane::new(Some(ctrl_ip), nodes.clone(), true, 42);

        // 1. ARP resolution for 10.0.0.254
        let mut arp_req = vec![0u8; 42];
        arp_req[0..6].copy_from_slice(&[0xff; 6]);
        arp_req[6..12].copy_from_slice(&guest_mac);
        arp_req[12..14].copy_from_slice(&ETH_TYPE_ARP.to_be_bytes());
        arp_req[14..16].copy_from_slice(&1u16.to_be_bytes());
        arp_req[16..18].copy_from_slice(&ETH_TYPE_IPV4.to_be_bytes());
        arp_req[18] = 6;
        arp_req[19] = 4;
        arp_req[20..22].copy_from_slice(&1u16.to_be_bytes());
        arp_req[22..28].copy_from_slice(&guest_mac);
        arp_req[28..32].copy_from_slice(&guest_ip);
        arp_req[38..42].copy_from_slice(&ctrl_ip);

        let arp_out = cp.on_frame(1_000, 0, &arp_req);
        assert_eq!(arp_out.frames.len(), 1);
        assert_eq!(&arp_out.frames[0].2[6..12], &CONTROL_MAC);

        // 2. POST /signal/leader-elected
        let syn = guest_tcp(guest_mac, guest_ip, ctrl_ip, 40000, 100, 0, TCP_SYN, &[]);
        let syn_out = cp.on_frame(2_000, 0, &syn);
        assert_eq!(syn_out.frames.len(), 1);
        let (_, syn_flags, ctrl_isn) = tcp_payload_from_frame(&syn_out.frames[0].2);
        assert_eq!(syn_flags, TCP_SYN | TCP_ACK);

        let req = b"POST /signal/leader-elected HTTP/1.1\r\nHost: falsim\r\nContent-Length: 10\r\n\r\n{\"term\":4}";
        let psh = guest_tcp(
            guest_mac,
            guest_ip,
            ctrl_ip,
            40000,
            101,
            ctrl_isn.wrapping_add(1),
            TCP_PSH | TCP_ACK,
            req,
        );
        let sig_out = cp.on_frame(3_000, 0, &psh);
        assert_eq!(sig_out.signals.len(), 1);
        assert_eq!(sig_out.signals[0].name, "leader-elected");
        assert_eq!(sig_out.signals[0].payload, "{\"term\":4}");
        assert!(!sig_out.signals[0].barrier);
        let (http_resp, resp_flags, _) = tcp_payload_from_frame(&sig_out.frames[0].2);
        let resp_text = String::from_utf8_lossy(http_resp);
        assert!(resp_text.starts_with("HTTP/1.1 200 OK"), "{resp_text}");
        assert_ne!(resp_flags & TCP_FIN, 0);

        // 3. GET /barrier/ready -> snapshot -> release two different payloads!
        let syn2 = guest_tcp(guest_mac, guest_ip, ctrl_ip, 40001, 500, 0, TCP_SYN, &[]);
        let syn2_out = cp.on_frame(4_000, 0, &syn2);
        let (_, _, ctrl_isn2) = tcp_payload_from_frame(&syn2_out.frames[0].2);
        let req2 = b"GET /barrier/ready HTTP/1.1\r\nHost: falsim\r\n\r\n";
        let psh2 = guest_tcp(
            guest_mac,
            guest_ip,
            ctrl_ip,
            40001,
            501,
            ctrl_isn2.wrapping_add(1),
            TCP_PSH | TCP_ACK,
            req2,
        );
        let bar_out = cp.on_frame(5_000, 0, &psh2);
        assert_eq!(bar_out.signals.len(), 1);
        assert!(bar_out.signals[0].barrier);
        assert_eq!(bar_out.signals[0].name, "ready");
        // Only TCP ACK so far: HTTP response is held open!
        let (ack_payload, ack_flags, _) = tcp_payload_from_frame(&bar_out.frames[0].2);
        assert!(ack_payload.is_empty());
        assert_eq!(ack_flags, TCP_ACK);

        // Client half-closes write side (`shutdown(SHUT_WR)` like `printf | nc`):
        // control plane ACKs the FIN without closing the waiting barrier!
        let fin2 = guest_tcp(
            guest_mac,
            guest_ip,
            ctrl_ip,
            40001,
            501 + req2.len() as u32,
            ctrl_isn2.wrapping_add(1),
            TCP_FIN | TCP_ACK,
            &[],
        );
        let fin_out = cp.on_frame(5_500, 0, &fin2);
        let (_, fin_ack_flags, _) = tcp_payload_from_frame(&fin_out.frames[0].2);
        assert_eq!(fin_ack_flags, TCP_ACK);

        // Snapshot while waiting at barrier, then restore & release two branches!
        let snap = cp.snapshot();
        let rel_a = cp.release_barrier(
            6_000,
            "ready",
            None,
            200,
            "text/plain; charset=utf-8",
            b"branch-A",
        );
        assert_eq!(rel_a.released, 1);
        let (body_a, _, _) = tcp_payload_from_frame(&rel_a.frames[0].2);
        assert!(String::from_utf8_lossy(body_a).ends_with("\r\n\r\nbranch-A"));

        let mut cp_b = ControlPlane::restore(Some(ctrl_ip), nodes, 42, snap);
        let rel_b = cp_b.release_barrier(
            6_000,
            "ready",
            Some(0),
            200,
            "text/plain; charset=utf-8",
            b"branch-B",
        );
        assert_eq!(rel_b.released, 1);
        let (body_b, _, _) = tcp_payload_from_frame(&rel_b.frames[0].2);
        assert!(String::from_utf8_lossy(body_b).ends_with("\r\n\r\nbranch-B"));
    }

    pub(crate) fn http_roundtrip(
        cp: &mut ControlPlane,
        ctrl_ip: [u8; 4],
        guest_mac: [u8; 6],
        guest_ip: [u8; 4],
        port: u16,
        now_ns: u64,
        req: &[u8],
    ) -> String {
        let out = http_request(cp, ctrl_ip, guest_mac, guest_ip, port, now_ns, req);
        let (payload, _, _) = tcp_payload_from_frame(&out.frames[0].2);
        let text = String::from_utf8_lossy(payload);
        match text.split_once("\r\n\r\n") {
            Some((_, b)) => b.to_string(),
            None => text.into_owned(),
        }
    }

    fn http_request(
        cp: &mut ControlPlane,
        ctrl_ip: [u8; 4],
        guest_mac: [u8; 6],
        guest_ip: [u8; 4],
        port: u16,
        now_ns: u64,
        req: &[u8],
    ) -> ControlOutput {
        let syn = guest_tcp(guest_mac, guest_ip, ctrl_ip, port, 100, 0, TCP_SYN, &[]);
        let syn_out = cp.on_frame(now_ns, 0, &syn);
        let (_, _, isn) = tcp_payload_from_frame(&syn_out.frames[0].2);
        let psh = guest_tcp(
            guest_mac,
            guest_ip,
            ctrl_ip,
            port,
            101,
            isn.wrapping_add(1),
            TCP_PSH | TCP_ACK,
            req,
        );
        cp.on_frame(now_ns + 1_000, 0, &psh)
    }

    /// `/meta` names the node's locality and whether BUGGIFY is on, and legacy
    /// HTTP `/buggify/<site>` and `/probe/<name>` requests replay deterministically.
    #[test]
    fn meta_locality_and_legacy_http_probes_and_buggify() {
        let ctrl_ip = [10, 0, 0, 254];
        let guest_ip = [10, 0, 0, 1];
        let guest_mac = [0x52, 0x54, 0x00, 0x00, 0x00, 0x01];
        let nodes = vec![ControlNodeMeta {
            name: "n1".into(),
            ip: "10.0.0.1".into(),
            zone: Some("az-a".into()),
            rack: Some("rack-1".into()),
            dc: Some("dc-1".into()),
        }];
        let mut cp = ControlPlane::new(Some(ctrl_ip), nodes.clone(), true, 12345);

        let meta = http_roundtrip(
            &mut cp,
            ctrl_ip,
            guest_mac,
            guest_ip,
            41000,
            1_000,
            b"GET /meta HTTP/1.1\r\nHost: falsim\r\n\r\n",
        );
        assert!(meta.contains(r#""zone":"az-a""#), "{meta}");
        assert!(meta.contains(r#""rack":"rack-1""#), "{meta}");
        assert!(meta.contains(r#""dc":"dc-1""#), "{meta}");
        assert!(meta.contains(r#""buggify":true"#), "{meta}");

        let mut port = 41001;
        let mut activated_site = None;
        let mut inactive_site = None;
        for i in 0..32u32 {
            let req = format!("GET /buggify/site-{i}?p=1.0 HTTP/1.1\r\nHost: falsim\r\n\r\n");
            let body = http_roundtrip(
                &mut cp,
                ctrl_ip,
                guest_mac,
                guest_ip,
                port,
                10_000 + u64::from(i) * 5_000,
                req.as_bytes(),
            );
            port += 1;
            if body.contains(r#""activated":true"#) {
                assert!(body.contains(r#""fire":true"#), "{body}");
                activated_site.get_or_insert(format!("site-{i}"));
            } else {
                assert!(body.contains(r#""fire":false"#), "{body}");
                inactive_site.get_or_insert(format!("site-{i}"));
            }
        }
        let act = activated_site.expect("at least one site activates");
        let inact = inactive_site.expect("at least one site stays inactive");
        assert_eq!(cp.legacy_buggify_sites().get(&act), Some(&true));
        assert_eq!(cp.legacy_buggify_sites().get(&inact), Some(&false));

        cp.set_buggify(false);
        let req = format!("GET /buggify/{act}?p=1.0 HTTP/1.1\r\nHost: falsim\r\n\r\n");
        let body = http_roundtrip(
            &mut cp,
            ctrl_ip,
            guest_mac,
            guest_ip,
            port,
            500_000,
            req.as_bytes(),
        );
        port += 1;
        assert!(body.contains(r#""fire":false"#), "{body}");
        assert!(body.contains(r#""enabled":false"#), "{body}");

        let p1 = http_roundtrip(
            &mut cp,
            ctrl_ip,
            guest_mac,
            guest_ip,
            port,
            600_000,
            b"POST /probe/recovery-complete HTTP/1.1\r\nHost: falsim\r\nContent-Length: 0\r\n\r\n",
        );
        port += 1;
        assert!(p1.contains(r#""count":1"#), "{p1}");
        let snap = cp.snapshot();
        let mut cp2 = ControlPlane::restore(Some(ctrl_ip), nodes, 12345, snap);
        assert!(!cp2.buggify_enabled());
        let p2 = http_roundtrip(
            &mut cp2,
            ctrl_ip,
            guest_mac,
            guest_ip,
            port,
            700_000,
            b"GET /probe/recovery-complete HTTP/1.1\r\nHost: falsim\r\n\r\n",
        );
        assert!(p2.contains(r#""count":2"#), "{p2}");
        assert_eq!(cp2.legacy_probes().get("recovery-complete"), Some(&2));
    }

    #[test]
    fn queued_controls_expire_when_a_boot_reuses_a_tcp_port() {
        let mut cp = ControlPlane::new(Some([10, 0, 0, 254]), vec![], false, 7);
        let req = b"POST /sim/intervention HTTP/1.1\r\nHost: falsim\r\nContent-Length: 2\r\n\r\n{}";
        let request = |cp: &mut ControlPlane, now| {
            http_request(
                cp,
                [10, 0, 0, 254],
                [2, 0, 0, 0, 0, 1],
                [10, 0, 0, 1],
                45000,
                now,
                req,
            )
            .signals
            .remove(0)
        };
        let old = request(&mut cp, 100);
        assert!(cp.waiting_for(&old));
        cp.drop_node(0);
        let new = request(&mut cp, 2000);
        assert!(!cp.waiting_for(&old));
        assert!(cp.waiting_for(&new));
    }

    #[test]
    fn guest_sim_control_and_fork_routes_use_barriers() {
        let ctrl_ip = [10, 0, 0, 254];
        let guest_ip = [10, 0, 0, 1];
        let guest_mac = [0x02, 0xfa, 0x15, 0x00, 0x00, 0x01];
        let nodes = vec![ControlNodeMeta {
            name: "driver".into(),
            ip: "10.0.0.1".into(),
            zone: None,
            rack: None,
            dc: None,
        }];
        let mut cp = ControlPlane::new(Some(ctrl_ip), nodes, false, 7);

        // 1. POST /sim/network/partition holds on internal barrier `__falsim_ctl:network/partition`.
        let req_body = br#"{"a":["db"],"b":["app"],"symmetric":true}"#;
        let req = format!(
            "POST /sim/network/partition HTTP/1.1\r\nHost: falsim\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            req_body.len(),
            std::str::from_utf8(req_body).unwrap(),
        );
        let syn = guest_tcp(guest_mac, guest_ip, ctrl_ip, 45000, 1000, 0, TCP_SYN, &[]);
        let syn_out = cp.on_frame(100, 0, &syn);
        let (_, _, ctrl_isn) = tcp_payload_from_frame(&syn_out.frames[0].2);
        let data = guest_tcp(
            guest_mac,
            guest_ip,
            ctrl_ip,
            45000,
            1001,
            ctrl_isn.wrapping_add(1),
            TCP_ACK | TCP_PSH,
            req.as_bytes(),
        );
        let out = cp.on_frame(200, 0, &data);
        assert_eq!(out.signals.len(), 1);
        assert!(cp.waiting_for(&out.signals[0]));
        let mut stale = out.signals[0].clone();
        stale.conn_id = Some(0);
        assert!(!cp.waiting_for(&stale));
        let ctl_barrier = out.signals[0].name.clone();
        assert_eq!(ctl_barrier, "__falsim_ctl:1:network/partition");
        assert!(out.signals[0].barrier);
        assert_eq!(out.signals[0].payload, std::str::from_utf8(req_body).unwrap());

        let rel_out = cp.release_barrier(
            300,
            &ctl_barrier,
            Some(0),
            200,
            "application/json",
            br#"{"ok":true,"blocked_links":2}"#,
        );
        assert!(!cp.waiting_for(&out.signals[0]));
        assert!(!rel_out.frames.is_empty());
        let (resp_bytes, _, _) = tcp_payload_from_frame(&rel_out.frames[0].2);
        let resp_str = String::from_utf8_lossy(resp_bytes);
        assert!(resp_str.contains("200 OK"), "{resp_str}");
        assert!(resp_str.contains(r#""blocked_links":2"#), "{resp_str}");

        // 2. Concurrent same-op requests get distinct per-request barriers so replies never collide.
        let syn_a = guest_tcp(guest_mac, guest_ip, ctrl_ip, 45010, 3000, 0, TCP_SYN, &[]);
        let syn_a_out = cp.on_frame(310, 0, &syn_a);
        let (_, _, isn_a) = tcp_payload_from_frame(&syn_a_out.frames[0].2);
        let syn_b = guest_tcp(guest_mac, guest_ip, ctrl_ip, 45011, 4000, 0, TCP_SYN, &[]);
        let syn_b_out = cp.on_frame(311, 0, &syn_b);
        let (_, _, isn_b) = tcp_payload_from_frame(&syn_b_out.frames[0].2);
        let log_req = b"POST /sim/logs HTTP/1.1\r\nHost: falsim\r\nContent-Length: 2\r\n\r\n{}";
        let out_a = cp.on_frame(
            320,
            0,
            &guest_tcp(
                guest_mac,
                guest_ip,
                ctrl_ip,
                45010,
                3001,
                isn_a.wrapping_add(1),
                TCP_ACK | TCP_PSH,
                log_req,
            ),
        );
        let out_b = cp.on_frame(
            321,
            0,
            &guest_tcp(
                guest_mac,
                guest_ip,
                ctrl_ip,
                45011,
                4001,
                isn_b.wrapping_add(1),
                TCP_ACK | TCP_PSH,
                log_req,
            ),
        );
        assert_ne!(out_a.signals[0].name, out_b.signals[0].name);
        let rel_a = cp.release_barrier(330, &out_a.signals[0].name, Some(0), 200, "application/json", br#"{"n":"a"}"#);
        let rel_b = cp.release_barrier(331, &out_b.signals[0].name, Some(0), 200, "application/json", br#"{"n":"b"}"#);
        assert_eq!(rel_a.frames.len(), 1);
        assert_eq!(rel_b.frames.len(), 1);
        assert!(String::from_utf8_lossy(tcp_payload_from_frame(&rel_a.frames[0].2).0).contains(r#""n":"a""#));
        assert!(String::from_utf8_lossy(tcp_payload_from_frame(&rel_b.frames[0].2).0).contains(r#""n":"b""#));

        // 3. POST /fork holds on a unique per-request `__falsim_fork:<seq>` barrier.
        let fork_body = br#"{"branches":["a","b"],"name":"warm"}"#;
        let fork_req = format!(
            "POST /fork HTTP/1.1\r\nHost: falsim\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            fork_body.len(),
            std::str::from_utf8(fork_body).unwrap(),
        );
        let syn2 = guest_tcp(guest_mac, guest_ip, ctrl_ip, 45001, 2000, 0, TCP_SYN, &[]);
        let syn2_out = cp.on_frame(400, 0, &syn2);
        let (_, _, ctrl_isn2) = tcp_payload_from_frame(&syn2_out.frames[0].2);
        let data2 = guest_tcp(
            guest_mac,
            guest_ip,
            ctrl_ip,
            45001,
            2001,
            ctrl_isn2.wrapping_add(1),
            TCP_ACK | TCP_PSH,
            fork_req.as_bytes(),
        );
        let fork_out = cp.on_frame(500, 0, &data2);
        assert_eq!(fork_out.signals.len(), 1);
        assert!(fork_out.signals[0].name.starts_with("__falsim_fork:"));
        assert!(fork_out.signals[0].barrier);
        assert_eq!(fork_out.signals[0].payload, std::str::from_utf8(fork_body).unwrap());

        // 3. Invalid `/sim/` (empty op) returns 404 immediately without opening a barrier.
        let bad = http_roundtrip(
            &mut cp,
            ctrl_ip,
            guest_mac,
            guest_ip,
            45002,
            600,
            b"POST /sim/ HTTP/1.1\r\nHost: falsim\r\nContent-Length: 0\r\n\r\n",
        );
        assert!(bad.contains("not found"), "{bad}");
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "test helper building a guest TCP segment with explicit receive window"
    )]
    fn guest_tcp_win(
        src_mac: [u8; 6],
        src_ip: [u8; 4],
        dst_ip: [u8; 4],
        src_port: u16,
        seq: u32,
        ack: u32,
        flags: u8,
        window: u16,
        payload: &[u8],
    ) -> Vec<u8> {
        let mut tcp = vec![0u8; 20 + payload.len()];
        tcp[0..2].copy_from_slice(&src_port.to_be_bytes());
        tcp[2..4].copy_from_slice(&CONTROL_PORT.to_be_bytes());
        tcp[4..8].copy_from_slice(&seq.to_be_bytes());
        tcp[8..12].copy_from_slice(&ack.to_be_bytes());
        tcp[12] = 5 << 4;
        tcp[13] = flags;
        tcp[14..16].copy_from_slice(&window.to_be_bytes());
        tcp[20..].copy_from_slice(payload);
        let csum = tcp_checksum(src_ip, dst_ip, &tcp);
        tcp[16..18].copy_from_slice(&csum.to_be_bytes());
        build_ipv4_frame(CONTROL_MAC, src_mac, src_ip, dst_ip, IP_PROTO_TCP, 1, &tcp)
    }

    #[test]
    fn tcp_sender_respects_window_credit_zero_window_and_snapshot_parity() {
        let ctrl_ip = [10, 0, 0, 254];
        let guest_ip = [10, 0, 0, 1];
        let guest_mac = [0x52, 0x54, 0x00, 0x00, 0x00, 0x01];
        let nodes = vec![ControlNodeMeta {
            name: "n1".into(),
            ip: "10.0.0.1".into(),
            zone: None,
            rack: None,
            dc: None,
        }];
        let mut cp = ControlPlane::new(Some(ctrl_ip), nodes, false, 7);

        let port = 46000;
        let syn = guest_tcp_win(guest_mac, guest_ip, ctrl_ip, port, 1000, 0, TCP_SYN, 3000, &[]);
        let syn_out = cp.on_frame(10, 0, &syn);
        let (_, _, ctrl_isn) = tcp_payload_from_frame(&syn_out.frames[0].2);
        let base_seq = ctrl_isn.wrapping_add(1);

        let req = b"POST /sim/cat HTTP/1.1\r\nHost: falsim\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}";
        let req_out = cp.on_frame(
            20,
            0,
            &guest_tcp_win(
                guest_mac,
                guest_ip,
                ctrl_ip,
                port,
                1001,
                base_seq,
                TCP_ACK | TCP_PSH,
                3000,
                req,
            ),
        );
        let barrier_name = req_out.signals[0].name.clone();
        let guest_next_seq = 1001 + req.len() as u32;

        // Release a 64 KiB raw payload while guest advertises only a 3000-byte window.
        let body: Vec<u8> = (0..(64 * 1024)).map(|i| (i % 251) as u8).collect();
        let rel = cp.release_barrier(
            30,
            &barrier_name,
            Some(0),
            200,
            "application/octet-stream",
            &body,
        );
        let mut received = BTreeMap::<u32, Vec<u8>>::new();
        let mut initial_bytes = 0usize;
        for (_, _, frame) in &rel.frames {
            let (payload, _, seq) = tcp_payload_from_frame(frame);
            initial_bytes += payload.len();
            received.insert(seq.wrapping_sub(base_seq), payload.to_vec());
        }
        assert!(
            initial_bytes <= 3000,
            "initial burst {initial_bytes} must not exceed guest window 3000"
        );

        // Partial ACK with zero window must send 0 bytes (zero-window stall).
        let first_seg_len = received[&0].len() as u32;
        let zero_wnd_out = cp.on_frame(
            40,
            0,
            &guest_tcp_win(
                guest_mac,
                guest_ip,
                ctrl_ip,
                port,
                guest_next_seq,
                base_seq.wrapping_add(first_seg_len),
                TCP_ACK,
                0,
                &[],
            ),
        );
        assert!(
            zero_wnd_out.frames.is_empty(),
            "zero window must not emit data segments"
        );

        // Mid-transfer snapshot/restore must emit bit-for-bit identical frames
        // when fed the same subsequent ACK sequence.
        let snap = cp.snapshot();
        let mut restored = ControlPlane::restore(
            Some(ctrl_ip),
            vec![ControlNodeMeta {
                name: "n1".into(),
                ip: "10.0.0.1".into(),
                zone: None,
                rack: None,
                dc: None,
            }],
            7,
            snap,
        );
        let probe_ack = guest_tcp_win(
            guest_mac,
            guest_ip,
            ctrl_ip,
            port,
            guest_next_seq,
            base_seq.wrapping_add(first_seg_len),
            TCP_ACK,
            3000,
            &[],
        );
        let orig_next = cp.on_frame(50, 0, &probe_ack);
        let restored_next = restored.on_frame(50, 0, &probe_ack);
        assert_eq!(orig_next.frames, restored_next.frames);
        for (_, _, frame) in &orig_next.frames {
            let (payload, _, seq) = tcp_payload_from_frame(frame);
            if !payload.is_empty() {
                received.insert(seq.wrapping_sub(base_seq), payload.to_vec());
            }
        }

        // Drain the rest of the 64 KiB stream with 4096-byte windows until FIN.
        let mut cum_acked = first_seg_len;
        let mut saw_fin = false;
        let mut tick = 100u64;
        while !saw_fin {
            // Advance cumulative ACK through contiguous received bytes.
            while let Some(seg) = received.get(&cum_acked) {
                if seg.is_empty() {
                    break;
                }
                cum_acked += seg.len() as u32;
            }
            let out = cp.on_frame(
                tick,
                0,
                &guest_tcp_win(
                    guest_mac,
                    guest_ip,
                    ctrl_ip,
                    port,
                    guest_next_seq,
                    base_seq.wrapping_add(cum_acked),
                    TCP_ACK,
                    4096,
                    &[],
                ),
            );
            tick += 10;
            assert!(!out.frames.is_empty(), "stalled at cum_acked={cum_acked}");
            let mut burst_bytes = 0usize;
            for (_, _, frame) in &out.frames {
                let (payload, flags, seq) = tcp_payload_from_frame(frame);
                burst_bytes += payload.len();
                if (flags & TCP_FIN) != 0 {
                    saw_fin = true;
                }
                if !payload.is_empty() {
                    received.insert(seq.wrapping_sub(base_seq), payload.to_vec());
                }
            }
            assert!(
                burst_bytes <= 4096,
                "burst {burst_bytes} exceeded advertised window 4096"
            );
        }

        // Reassemble the entire HTTP response and verify exact 64 KiB payload.
        let mut assembled = Vec::new();
        let mut cursor = 0u32;
        while let Some(seg) = received.get(&cursor) {
            assembled.extend_from_slice(seg);
            cursor += seg.len() as u32;
        }
        let sep = assembled
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .expect("HTTP header separator");
        assert_eq!(&assembled[sep + 4..], body.as_slice());

        // Oversized incomplete request (> 64 KiB) immediately returns HTTP 413.
        let syn2 = guest_tcp_win(guest_mac, guest_ip, ctrl_ip, 46001, 100, 0, TCP_SYN, 65535, &[]);
        let syn2_out = cp.on_frame(5000, 0, &syn2);
        let (_, _, ctrl_isn2) = tcp_payload_from_frame(&syn2_out.frames[0].2);
        let mut seq2 = 101u32;
        let big_head = b"POST /sim/report HTTP/1.1\r\nHost: falsim\r\nContent-Length: 100000\r\n\r\n";
        let mut got_413 = false;
        let mut first = true;
        for i in 0..60 {
            let chunk: Vec<u8> = if first {
                first = false;
                big_head.to_vec()
            } else {
                vec![b'a'; 1400]
            };
            let out = cp.on_frame(
                5010 + i,
                0,
                &guest_tcp_win(
                    guest_mac,
                    guest_ip,
                    ctrl_ip,
                    46001,
                    seq2,
                    ctrl_isn2.wrapping_add(1),
                    TCP_ACK | TCP_PSH,
                    65535,
                    &chunk,
                ),
            );
            seq2 = seq2.wrapping_add(chunk.len() as u32);
            for (_, _, f) in &out.frames {
                let (p, _, _) = tcp_payload_from_frame(f);
                if String::from_utf8_lossy(p).starts_with("HTTP/1.1 413") {
                    got_413 = true;
                }
            }
            if got_413 {
                break;
            }
        }
        assert!(got_413, "expected HTTP 413 for oversized incomplete request");
    }

    #[test]
    fn keep_alive_reuses_connection_across_requests_barriers_forks_and_large_replies() {
        let ctrl_ip = [10, 0, 0, 254];
        let guest_ip = [10, 0, 0, 1];
        let guest_mac = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
        let mut cp = ControlPlane::new(
            Some(ctrl_ip),
            vec![ControlNodeMeta {
                name: "n0".into(),
                ip: "10.0.0.1".into(),
                zone: None,
                rack: None,
                dc: None,
            }],
            false,
            42,
        );
        let sport = 47000;
        let syn_out = cp.on_frame(
            100,
            0,
            &guest_tcp_win(guest_mac, guest_ip, ctrl_ip, sport, 5000, 0, TCP_SYN, 65535, &[]),
        );
        let (_, _, ctrl_isn) = tcp_payload_from_frame(&syn_out.frames[0].2);
        let mut gseq = 5001u32;
        let mut cseq = ctrl_isn.wrapping_add(1);

        // 1. First keep-alive request: GET /meta -> 200 OK with Connection: keep-alive, NO FIN.
        let req1 = b"GET /meta HTTP/1.1\r\nHost: falsim\r\nConnection: keep-alive\r\n\r\n";
        let out1 = cp.on_frame(
            200,
            0,
            &guest_tcp_win(guest_mac, guest_ip, ctrl_ip, sport, gseq, cseq, TCP_ACK | TCP_PSH, 65535, req1),
        );
        gseq = gseq.wrapping_add(req1.len() as u32);
        let (p1, f1, _) = tcp_payload_from_frame(&out1.frames[0].2);
        let s1 = String::from_utf8_lossy(p1);
        assert!(s1.starts_with("HTTP/1.1 200 OK") && s1.contains("Connection: keep-alive"), "{s1}");
        assert_eq!(f1 & TCP_FIN, 0, "keep-alive response must not send FIN");
        cseq = cseq.wrapping_add(p1.len() as u32);
        assert!(cp.snapshot().keep_alive_conns().is_empty());

        // 2. Second request on the SAME TCP connection: parked /fork barrier.
        let req2 = b"POST /fork HTTP/1.1\r\nHost: falsim\r\nConnection: keep-alive\r\nContent-Length: 2\r\n\r\n{}";
        let out2 = cp.on_frame(
            300,
            0,
            &guest_tcp_win(guest_mac, guest_ip, ctrl_ip, sport, gseq, cseq, TCP_ACK | TCP_PSH, 65535, req2),
        );
        gseq = gseq.wrapping_add(req2.len() as u32);
        assert_eq!(out2.signals.len(), 1);
        let barrier_name = out2.signals[0].name.clone();
        // Snapshot while parked: keep_alive_conns carries the in-flight conn_id!
        let snap = cp.snapshot();
        assert_eq!(snap.keep_alive_conns().len(), 1);

        // Fork A and Fork B both restore from `snap` and release with different bodies.
        let mut fork_b = ControlPlane::restore(Some(ctrl_ip), cp.nodes.clone(), 42, snap);

        let rel_a = cp.release_barrier(400, &barrier_name, Some(0), 200, "application/json", br#"{"branch":"A"}"#);
        let (pa, fa, _) = tcp_payload_from_frame(&rel_a.frames[0].2);
        let sa = String::from_utf8_lossy(pa);
        assert!(sa.contains("Connection: keep-alive") && sa.ends_with(r#"{"branch":"A"}"#), "{sa}");
        assert_eq!(fa & TCP_FIN, 0);
        let mut cseq_a = cseq.wrapping_add(pa.len() as u32);

        // Fork A immediately sends a 3rd request on the SAME socket, receiving a large
        // multi-segment response (> 16 * MSS) that spans ACKs.
        let req3 = b"POST /sim/cat HTTP/1.1\r\nHost: falsim\r\nConnection: keep-alive\r\nContent-Length: 2\r\n\r\n{}";
        let out3 = cp.on_frame(
            500,
            0,
            &guest_tcp_win(guest_mac, guest_ip, ctrl_ip, sport, gseq, cseq_a, TCP_ACK | TCP_PSH, 65535, req3),
        );
        let gseq_a = gseq.wrapping_add(req3.len() as u32);
        let cat_barrier = out3.signals[0].name.clone();
        let big_body = vec![b'Z'; 40_000];
        let rel_big = cp.release_barrier(600, &cat_barrier, Some(0), 200, "application/octet-stream", &big_body);
        assert!(!cp.snapshot().keep_alive_conns().is_empty(), "mid-send keep-alive must be tracked");
        let mut total_rx = 0usize;
        for (_, _, frame) in &rel_big.frames {
            let (pl, fl, _) = tcp_payload_from_frame(frame);
            assert_eq!(fl & TCP_FIN, 0);
            total_rx += pl.len();
            cseq_a = cseq_a.wrapping_add(pl.len() as u32);
        }
        // Snapshot mid-send and restore before ACK finishes remaining segments.
        let mid_snap = cp.snapshot();
        cp = ControlPlane::restore(Some(ctrl_ip), cp.nodes.clone(), 42, mid_snap);
        let ack_out = cp.on_frame(
            700,
            0,
            &guest_tcp_win(guest_mac, guest_ip, ctrl_ip, sport, gseq_a, cseq_a, TCP_ACK, 65535, &[]),
        );
        for (_, _, frame) in &ack_out.frames {
            let (pl, fl, _) = tcp_payload_from_frame(frame);
            assert_eq!(fl & TCP_FIN, 0);
            total_rx += pl.len();
            cseq_a = cseq_a.wrapping_add(pl.len() as u32);
        }
        assert!(total_rx > 40_000);
        assert!(cp.snapshot().keep_alive_conns().is_empty());

        // Idle guest FIN cleanly receives FIN|ACK and removes the connection.
        let fin_out = cp.on_frame(
            800,
            0,
            &guest_tcp_win(guest_mac, guest_ip, ctrl_ip, sport, gseq_a, cseq_a, TCP_FIN | TCP_ACK, 65535, &[]),
        );
        let (_, f_fin, _) = tcp_payload_from_frame(&fin_out.frames[0].2);
        assert_eq!(f_fin & (TCP_FIN | TCP_ACK), TCP_FIN | TCP_ACK);

        // Fork B independently releases with branch B and stays open too.
        let rel_b = fork_b.release_barrier(400, &barrier_name, Some(0), 200, "application/json", br#"{"branch":"B"}"#);
        let (pb, fb, _) = tcp_payload_from_frame(&rel_b.frames[0].2);
        let sb = String::from_utf8_lossy(pb);
        assert!(sb.contains("Connection: keep-alive") && sb.ends_with(r#"{"branch":"B"}"#), "{sb}");
        assert_eq!(fb & TCP_FIN, 0);
    }
}
