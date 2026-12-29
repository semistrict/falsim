//! VirtIO-MMIO v2 `virtio-net` device.
//!
//! Replaces the custom paravirtual `falsim-net` driver with a standard
//! VirtIO-MMIO v2 network interface (`DEVICE_ID = 1`). Linux's mainline
//! `virtio_net` driver binds directly, while [`VirtioNet::take_tx_frames`] and
//! [`VirtioNet::push_rx_frame`] bridge directly into the deterministic cluster
//! [`crate::net::NetSwitch`].

use std::collections::VecDeque;

use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};

use crate::memory::Mapping;
use crate::virtio_mmio::{
    Desc, INT_CONFIG, INT_VRING, REG_CONFIG_BASE, REG_CONFIG_GENERATION, REG_DEVICE_FEATURES,
    REG_DEVICE_FEATURES_SEL, REG_DEVICE_ID, REG_DRIVER_FEATURES, REG_DRIVER_FEATURES_SEL,
    REG_INTERRUPT_ACK, REG_INTERRUPT_STATUS, REG_MAGIC, REG_QUEUE_DESC_HIGH, REG_QUEUE_DESC_LOW,
    REG_QUEUE_DEVICE_HIGH, REG_QUEUE_DEVICE_LOW, REG_QUEUE_DRIVER_HIGH, REG_QUEUE_DRIVER_LOW,
    REG_QUEUE_NOTIFY, REG_QUEUE_NUM, REG_QUEUE_NUM_MAX, REG_QUEUE_READY, REG_QUEUE_SEL,
    REG_SHM_LEN_HIGH, REG_SHM_LEN_LOW, REG_STATUS, REG_VENDOR_ID, REG_VERSION, STATUS_DRIVER_OK,
    STATUS_FEATURES_OK, VIRTIO_F_VERSION_1, VIRTIO_F_VERSION_1_HIGH, VIRTIO_MMIO_MAGIC,
    VIRTIO_MMIO_VERSION, VIRTIO_RING_F_EVENT_IDX, VIRTIO_RING_F_INDIRECT_DESC, VIRTIO_VENDOR_ID,
    VRING_DESC_F_WRITE, VringState, check_avail_pending, gpa_slice_mut, preflight_event_idx,
    preflight_push_used_at, push_used, read_avail_head, read_chain_readable, read_used_event,
    record_dirty, restore_queues, set_high, set_low, validate_sync_vring, vring_need_event,
    walk_chain_with_indirect, writable_capacity, write_avail_event,
};

const VIRTIO_ID_NET: u32 = 1;
const VIRTIO_NET_F_CSUM: u32 = 1 << 0;
const VIRTIO_NET_F_GUEST_CSUM: u32 = 1 << 1;
const VIRTIO_NET_F_MTU: u32 = 1 << 3;
const VIRTIO_NET_F_MAC: u32 = 1 << 5;
const VIRTIO_NET_F_GUEST_TSO4: u32 = 1 << 7;
const VIRTIO_NET_F_HOST_TSO4: u32 = 1 << 11;
const VIRTIO_NET_F_MRG_RXBUF: u32 = 1 << 15;

const OFFERED_LEGACY_FEATURES_LOW: u32 = VIRTIO_NET_F_MAC;
const OFFERED_FAST_FEATURES_LOW: u32 = VIRTIO_NET_F_CSUM
    | VIRTIO_NET_F_GUEST_CSUM
    | VIRTIO_NET_F_MTU
    | VIRTIO_NET_F_MAC
    | VIRTIO_NET_F_GUEST_TSO4
    | VIRTIO_NET_F_HOST_TSO4
    | VIRTIO_NET_F_MRG_RXBUF
    | VIRTIO_RING_F_INDIRECT_DESC
    | VIRTIO_RING_F_EVENT_IDX;

/// Standard Ethernet MTU advertised via `VIRTIO_NET_F_MTU` in fast-path mode.
const ETH_MTU: u16 = 1500;

fn offered_features_for(fast_path: bool) -> u64 {
    let low = if fast_path {
        OFFERED_FAST_FEATURES_LOW
    } else {
        OFFERED_LEGACY_FEATURES_LOW
    };
    VIRTIO_F_VERSION_1 | u64::from(low)
}

/// Validates VirtIO 1.2 feature acceptance and §5.1.3.1 offload dependencies
/// (`HOST_TSO4 => CSUM`, `GUEST_TSO4 => GUEST_CSUM`).
fn validate_net_driver_features(driver_features: u64, fast_path: bool) -> bool {
    let offered = offered_features_for(fast_path);
    if (driver_features & VIRTIO_F_VERSION_1) == 0 || (driver_features & !offered) != 0 {
        return false;
    }
    if (driver_features & u64::from(VIRTIO_NET_F_HOST_TSO4)) != 0
        && (driver_features & u64::from(VIRTIO_NET_F_CSUM)) == 0
    {
        return false;
    }
    if (driver_features & u64::from(VIRTIO_NET_F_GUEST_TSO4)) != 0
        && (driver_features & u64::from(VIRTIO_NET_F_GUEST_CSUM)) == 0
    {
        return false;
    }
    true
}

const QUEUE_NUM_MAX: u32 = 256;

/// Size of `struct virtio_net_hdr_v1` in VirtIO 1.0 modern mode.
const VIRTIO_NET_HDR_LEN: usize = 12;

const VIRTIO_NET_HDR_F_NEEDS_CSUM: u8 = 1 << 0;
const VIRTIO_NET_HDR_GSO_NONE: u8 = 0;
const VIRTIO_NET_HDR_GSO_TCPV4: u8 = 1;
const VIRTIO_NET_HDR_GSO_TYPE_MASK: u8 = 0x7f;

/// Maximum standard Ethernet frame size (14-byte Ethernet header + 1500-byte MTU).
const ETH_MTU_FRAME_LEN: usize = 14 + 1500;

/// Upper bound on a single guest TX Ethernet frame plus VirtIO net header
/// (14-byte Ethernet header + 65,535-byte IPv4 TSO4 super-frame).
const MAX_TX_PACKET_BYTES: usize = VIRTIO_NET_HDR_LEN + 14 + 65_535;

/// Outcome of a `VirtioNet` MMIO write or RX delivery.
#[derive(Debug, Default)]
pub struct NetWriteOutcome {
    pub irq_level: bool,
    pub dirty_pages: Vec<usize>,
}

/// Serializable snapshot of [`VirtioNet`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VirtioNetSnapshot {
    pub mac: [u8; 6],
    pub status: u32,
    pub device_features_sel: u32,
    pub driver_features_sel: u32,
    pub driver_features: u64,
    pub queue_sel: u32,
    pub interrupt_status: u32,
    pub queues: Vec<VringState>,
    pub tx_queue: Vec<(u64, Vec<u8>)>,
}

impl VirtioNetSnapshot {
    /// Validates structural invariants shared by restore and `falsim gc`.
    pub fn validate(&self) -> Result<()> {
        if self.queues.len() != 2 {
            bail!(
                "virtio-net snapshot contains {} queues (expected 2)",
                self.queues.len()
            );
        }
        if (self.interrupt_status & !(INT_VRING | INT_CONFIG)) != 0 {
            bail!(
                "virtio-net snapshot has invalid interrupt_status {:#x}",
                self.interrupt_status
            );
        }
        for (idx, q) in self.queues.iter().enumerate() {
            validate_sync_vring("virtio-net", idx, q, QUEUE_NUM_MAX)?;
        }
        Ok(())
    }

    /// Validates that accepted `driver_features` are permitted under
    /// `fast_path` (shared by restore and `falsim gc`). Snapshots taken before
    /// `STATUS_FEATURES_OK` is set are allowed to carry in-progress writes.
    pub fn validate_features(&self, fast_path: bool) -> Result<()> {
        if (self.status & STATUS_FEATURES_OK) != 0
            && !validate_net_driver_features(self.driver_features, fast_path)
        {
            bail!(
                "virtio-net snapshot has invalid accepted driver_features {:#x} \
                 for fast_path={fast_path} (offered {:#x})",
                self.driver_features,
                offered_features_for(fast_path)
            );
        }
        Ok(())
    }
}

/// VirtIO-MMIO v2 `virtio-net` device (queue 0 = RX, queue 1 = TX).
#[derive(Clone, Debug)]
pub struct VirtioNet {
    mac: [u8; 6],
    fast_path: bool,
    status: u32,
    device_features_sel: u32,
    driver_features_sel: u32,
    driver_features: u64,
    queue_sel: u32,
    interrupt_status: u32,
    queues: [VringState; 2],
    tx_queue: VecDeque<(u64, Vec<u8>)>,
}

impl Default for VirtioNet {
    fn default() -> Self {
        Self::new([0x02, 0x52, 0x57, 0x00, 0x00, 0x01])
    }
}

impl VirtioNet {
    pub fn new(mac: [u8; 6]) -> Self {
        Self::with_fast_path(mac, false)
    }

    pub fn with_fast_path(mac: [u8; 6], fast_path: bool) -> Self {
        Self {
            mac,
            fast_path,
            status: 0,
            device_features_sel: 0,
            driver_features_sel: 0,
            driver_features: 0,
            queue_sel: 0,
            interrupt_status: 0,
            queues: [VringState::default(), VringState::default()],
            tx_queue: VecDeque::new(),
        }
    }

    fn offered_features_low(&self) -> u32 {
        if self.fast_path {
            OFFERED_FAST_FEATURES_LOW
        } else {
            OFFERED_LEGACY_FEATURES_LOW
        }
    }

    fn accepted_features(&self) -> u64 {
        if (self.status & STATUS_FEATURES_OK) != 0
            && validate_net_driver_features(self.driver_features, self.fast_path)
        {
            self.driver_features
        } else {
            0
        }
    }

    fn driver_ready(&self) -> bool {
        !self.fast_path || (self.status & STATUS_DRIVER_OK) != 0
    }

    fn event_idx_enabled(&self) -> bool {
        (self.accepted_features() & u64::from(VIRTIO_RING_F_EVENT_IDX)) != 0
    }

    fn indirect_desc_enabled(&self) -> bool {
        (self.accepted_features() & u64::from(VIRTIO_RING_F_INDIRECT_DESC)) != 0
    }

    fn mrg_rxbuf_enabled(&self) -> bool {
        (self.accepted_features() & u64::from(VIRTIO_NET_F_MRG_RXBUF)) != 0
    }

    fn host_csum_enabled(&self) -> bool {
        (self.accepted_features() & u64::from(VIRTIO_NET_F_CSUM)) != 0
    }

    fn host_tso4_enabled(&self) -> bool {
        let mask = u64::from(VIRTIO_NET_F_CSUM | VIRTIO_NET_F_HOST_TSO4);
        (self.accepted_features() & mask) == mask
    }

    fn guest_tso4_enabled(&self) -> bool {
        let mask = u64::from(VIRTIO_NET_F_GUEST_CSUM | VIRTIO_NET_F_GUEST_TSO4);
        (self.accepted_features() & mask) == mask
    }

    /// Returns true when the guest has negotiated `VIRTIO_NET_F_GUEST_TSO4`
    /// (with `VIRTIO_NET_F_GUEST_CSUM`) and can accept coalesced IPv4 TSO4
    /// super-frames directly on its RX ring.
    pub fn accepts_tso4_rx(&self) -> bool {
        self.fast_path && self.driver_ready() && self.guest_tso4_enabled()
    }

    pub fn snapshot(&self) -> VirtioNetSnapshot {
        VirtioNetSnapshot {
            mac: self.mac,
            status: self.status,
            device_features_sel: self.device_features_sel,
            driver_features_sel: self.driver_features_sel,
            driver_features: self.driver_features,
            queue_sel: self.queue_sel,
            interrupt_status: self.interrupt_status,
            queues: self.queues.to_vec(),
            tx_queue: self.tx_queue.iter().cloned().collect(),
        }
    }

    pub fn restore(&mut self, snap: &VirtioNetSnapshot) {
        self.mac = snap.mac;
        self.status = snap.status;
        self.device_features_sel = snap.device_features_sel;
        self.driver_features_sel = snap.driver_features_sel;
        self.driver_features = snap.driver_features;
        self.queue_sel = snap.queue_sel;
        self.interrupt_status = snap.interrupt_status;
        restore_queues(&mut self.queues, &snap.queues);
        self.tx_queue = snap.tx_queue.iter().cloned().collect();
    }

    pub fn irq_pending(&self) -> bool {
        self.interrupt_status != 0
    }

    /// Takes and clears `interrupt_status` for fast shared-page VirtIO IRQ delivery.
    pub fn take_interrupt_status(&mut self) -> u32 {
        std::mem::replace(&mut self.interrupt_status, 0)
    }

    /// Resets volatile device state while preserving the configured MAC.
    pub fn reset(&mut self) {
        self.status = 0;
        self.device_features_sel = 0;
        self.driver_features_sel = 0;
        self.driver_features = 0;
        self.queue_sel = 0;
        self.interrupt_status = 0;
        for q in &mut self.queues {
            q.reset();
        }
        self.tx_queue.clear();
    }

    /// Returns true if the guest `rx` ring is ready to accept inbound frames.
    pub fn rx_ready(&self) -> bool {
        self.driver_ready() && self.queues[0].is_valid(QUEUE_NUM_MAX)
    }

    /// Drains all Ethernet frames transmitted by the guest since the last call.
    pub fn take_tx_frames(&mut self) -> Vec<(u64, Vec<u8>)> {
        self.tx_queue.drain(..).collect()
    }

    /// Delivers one inbound Ethernet frame to the guest `rx` ring if suitably
    /// sized descriptor(s) are available. When `VIRTIO_NET_F_MRG_RXBUF` is
    /// negotiated, frames larger than a single RX buffer span multiple merged
    /// buffers transactionally; otherwise undersized RX chains are completed
    /// with `used_len = 0` without mutating guest RAM so the queue continues
    /// making forward progress.
    pub fn push_rx_frame(
        &mut self,
        frame: &[u8],
        ram_base: u64,
        ram: &mut Mapping,
    ) -> Result<(bool, NetWriteOutcome)> {
        if !self.driver_ready() || !self.queues[0].is_valid(QUEUE_NUM_MAX) {
            return Ok((false, NetWriteOutcome::default()));
        }

        let use_event_idx = self.event_idx_enabled();
        let allow_indirect = self.indirect_desc_enabled();
        let mrg_rxbuf = self.mrg_rxbuf_enabled();
        if use_event_idx {
            preflight_event_idx(&self.queues[0], QUEUE_NUM_MAX, ram_base, ram)?;
        }

        let mut hdr = [0u8; VIRTIO_NET_HDR_LEN];
        let mut patch_csum: Option<(usize, [u8; 2])> = None;
        if frame.len() > ETH_MTU_FRAME_LEN
            && self.guest_tso4_enabled()
            && let Some(tso) = parse_ipv4_tcp_gso(frame)
        {
            hdr[0] = VIRTIO_NET_HDR_F_NEEDS_CSUM;
            hdr[1] = VIRTIO_NET_HDR_GSO_TCPV4;
            hdr[2..4].copy_from_slice(&(tso.hdr_len as u16).to_le_bytes());
            hdr[4..6].copy_from_slice(&(tso.gso_size as u16).to_le_bytes());
            hdr[6..8].copy_from_slice(&(tso.csum_start as u16).to_le_bytes());
            hdr[8..10].copy_from_slice(&16u16.to_le_bytes());
            let want = ipv4_tcp_pseudo_checksum(frame, tso.ihl, tso.ip_tot_len).to_be_bytes();
            let csum_pos = tso.csum_start + 16;
            if frame[csum_pos..csum_pos + 2] != want {
                patch_csum = Some((VIRTIO_NET_HDR_LEN + csum_pos, want));
            }
        }

        let total_len = VIRTIO_NET_HDR_LEN + frame.len();
        let mut dirty_pages = Vec::new();
        let pending = check_avail_pending(&self.queues[0], QUEUE_NUM_MAX, ram_base, ram)?;
        if pending == 0 {
            return Ok((
                false,
                NetWriteOutcome {
                    irq_level: self.interrupt_status != 0,
                    dirty_pages,
                },
            ));
        }

        if mrg_rxbuf {
            let mut skipped_tiny: Vec<u16> = Vec::new();
            let mut gathered: Vec<(u16, Vec<Desc>, usize)> = Vec::new();
            let mut accum = 0usize;
            for i in 0..pending {
                let avail_idx = self.queues[0].next_avail.wrapping_add(i);
                let head = read_avail_head(&self.queues[0], QUEUE_NUM_MAX, avail_idx, ram_base, ram)?;
                let chain = walk_chain_with_indirect(
                    &self.queues[0],
                    QUEUE_NUM_MAX,
                    head,
                    allow_indirect,
                    ram_base,
                    ram,
                )?;
                let cap = writable_capacity(&chain, ram_base, ram)?;
                preflight_push_used_at(&self.queues[0], QUEUE_NUM_MAX, i, ram_base, ram)?;
                if gathered.is_empty() && cap < VIRTIO_NET_HDR_LEN {
                    skipped_tiny.push(head);
                    continue;
                }
                gathered.push((head, chain, cap));
                accum = accum.saturating_add(cap);
                if accum >= total_len {
                    break;
                }
            }

            let old_used = self.queues[0].next_used;
            if accum < total_len {
                // Not enough RX buffers posted yet: complete any leading invalid
                // `< VIRTIO_NET_HDR_LEN` buffers with len 0, but leave all valid
                // buffers untouched for retry once the guest refills the ring.
                if skipped_tiny.is_empty() {
                    return Ok((
                        false,
                        NetWriteOutcome {
                            irq_level: self.interrupt_status != 0,
                            dirty_pages,
                        },
                    ));
                }
                for head in skipped_tiny {
                    self.queues[0].next_avail = self.queues[0].next_avail.wrapping_add(1);
                    push_used(
                        &mut self.queues[0],
                        QUEUE_NUM_MAX,
                        head,
                        0,
                        ram_base,
                        ram,
                        &mut dirty_pages,
                    )?;
                }
                self.finish_rx_notifications(use_event_idx, old_used, ram_base, ram, &mut dirty_pages)?;
                return Ok((
                    false,
                    NetWriteOutcome {
                        irq_level: self.interrupt_status != 0,
                        dirty_pages,
                    },
                ));
            }

            // Commit phase: complete any leading invalid tiny buffers, then
            // scatter `[hdr, frame]` across `gathered` with `num_buffers`.
            for head in skipped_tiny {
                self.queues[0].next_avail = self.queues[0].next_avail.wrapping_add(1);
                push_used(
                    &mut self.queues[0],
                    QUEUE_NUM_MAX,
                    head,
                    0,
                    ram_base,
                    ram,
                    &mut dirty_pages,
                )?;
            }
            let num_buffers = gathered.len() as u16;
            hdr[10..12].copy_from_slice(&num_buffers.to_le_bytes());

            let mut off = 0usize;
            for (head, chain, cap) in gathered {
                let take = cap.min(total_len - off);
                write_chain_from_two_slices(
                    &chain,
                    &hdr,
                    frame,
                    patch_csum,
                    off,
                    take,
                    ram_base,
                    ram,
                    &mut dirty_pages,
                )?;
                off += take;
                self.queues[0].next_avail = self.queues[0].next_avail.wrapping_add(1);
                push_used(
                    &mut self.queues[0],
                    QUEUE_NUM_MAX,
                    head,
                    take as u32,
                    ram_base,
                    ram,
                    &mut dirty_pages,
                )?;
            }
            debug_assert_eq!(off, total_len);
            self.finish_rx_notifications(use_event_idx, old_used, ram_base, ram, &mut dirty_pages)?;
            return Ok((
                true,
                NetWriteOutcome {
                    irq_level: self.interrupt_status != 0,
                    dirty_pages,
                },
            ));
        }

        // Non-mergeable RX path: stage all skipped undersized heads and the
        // first fitting chain before mutating guest RAM or queue cursors.
        let mut skipped_short: Vec<u16> = Vec::new();
        let mut selected: Option<(u16, Vec<Desc>)> = None;
        for i in 0..pending {
            let avail_idx = self.queues[0].next_avail.wrapping_add(i);
            let head = read_avail_head(&self.queues[0], QUEUE_NUM_MAX, avail_idx, ram_base, ram)?;
            let chain = walk_chain_with_indirect(
                &self.queues[0],
                QUEUE_NUM_MAX,
                head,
                allow_indirect,
                ram_base,
                ram,
            )?;
            let cap = writable_capacity(&chain, ram_base, ram)?;
            preflight_push_used_at(&self.queues[0], QUEUE_NUM_MAX, i, ram_base, ram)?;
            if cap >= total_len {
                selected = Some((head, chain));
                break;
            }
            skipped_short.push(head);
        }

        // Commit phase.
        let old_used = self.queues[0].next_used;
        for head in skipped_short {
            self.queues[0].next_avail = self.queues[0].next_avail.wrapping_add(1);
            push_used(
                &mut self.queues[0],
                QUEUE_NUM_MAX,
                head,
                0,
                ram_base,
                ram,
                &mut dirty_pages,
            )?;
        }
        let delivered = if let Some((head, chain)) = selected {
            // VirtIO 1.2 §5.1.6.4.1 requires num_buffers = 1 without MRG_RXBUF;
            // preserve legacy 0 bytes when replaying pre-fast-path recordings.
            if self.fast_path {
                hdr[10..12].copy_from_slice(&1u16.to_le_bytes());
            }
            write_chain_from_two_slices(
                &chain,
                &hdr,
                frame,
                patch_csum,
                0,
                total_len,
                ram_base,
                ram,
                &mut dirty_pages,
            )?;
            self.queues[0].next_avail = self.queues[0].next_avail.wrapping_add(1);
            push_used(
                &mut self.queues[0],
                QUEUE_NUM_MAX,
                head,
                total_len as u32,
                ram_base,
                ram,
                &mut dirty_pages,
            )?;
            true
        } else {
            false
        };

        if self.queues[0].next_used != old_used {
            self.finish_rx_notifications(use_event_idx, old_used, ram_base, ram, &mut dirty_pages)?;
        }
        Ok((
            delivered,
            NetWriteOutcome {
                irq_level: self.interrupt_status != 0,
                dirty_pages,
            },
        ))
    }

    fn finish_rx_notifications(
        &mut self,
        use_event_idx: bool,
        old_used: u16,
        ram_base: u64,
        ram: &mut Mapping,
        dirty: &mut Vec<usize>,
    ) -> Result<()> {
        let should_irq = if use_event_idx {
            // Suppress redundant guest RX refill kicks: cluster RX delivery is
            // driven externally at slice boundaries, not by REG_QUEUE_NOTIFY(0).
            write_avail_event(
                &self.queues[0],
                QUEUE_NUM_MAX,
                self.queues[0].next_avail.wrapping_sub(1),
                ram_base,
                ram,
                dirty,
            )?;
            let used_event = read_used_event(&self.queues[0], QUEUE_NUM_MAX, ram_base, ram)?;
            vring_need_event(used_event, self.queues[0].next_used, old_used)
        } else {
            true
        };
        if should_irq {
            self.interrupt_status |= INT_VRING;
        }
        Ok(())
    }

    /// Reads a VirtIO-MMIO register at `offset`.
    pub fn read(&self, offset: u16, size: usize) -> u64 {
        if offset >= REG_CONFIG_BASE {
            let mut cfg = [0u8; 12];
            cfg[0..6].copy_from_slice(&self.mac);
            if self.fast_path {
                // VirtIO 1.2 §5.1.4: mtu sits at offset 10..12.
                cfg[10..12].copy_from_slice(&ETH_MTU.to_le_bytes());
            }
            let cfg_off = usize::from(offset - REG_CONFIG_BASE);
            let mut val = 0u64;
            for i in 0..size.min(8) {
                if let Some(&b) = cfg.get(cfg_off + i) {
                    val |= u64::from(b) << (i * 8);
                }
            }
            return val;
        }

        let val = match offset {
            REG_MAGIC => VIRTIO_MMIO_MAGIC,
            REG_VERSION => VIRTIO_MMIO_VERSION,
            REG_DEVICE_ID => VIRTIO_ID_NET,
            REG_VENDOR_ID => VIRTIO_VENDOR_ID,
            REG_DEVICE_FEATURES => match self.device_features_sel {
                0 => self.offered_features_low(),
                1 => VIRTIO_F_VERSION_1_HIGH,
                _ => 0,
            },
            REG_QUEUE_NUM_MAX => {
                if (self.queue_sel as usize) < self.queues.len() {
                    QUEUE_NUM_MAX
                } else {
                    0
                }
            }
            REG_QUEUE_READY => self
                .queues
                .get(self.queue_sel as usize)
                .map_or(0, |q| u32::from(q.ready)),
            REG_INTERRUPT_STATUS => self.interrupt_status,
            REG_STATUS => self.status,
            REG_SHM_LEN_LOW | REG_SHM_LEN_HIGH => u32::MAX,
            REG_CONFIG_GENERATION => 0,
            _ => 0,
        };
        u64::from(val)
    }

    /// Writes `val` to MMIO register `offset` and processes any notified queue.
    pub fn write(
        &mut self,
        offset: u16,
        val: u64,
        now_ns: u64,
        ram_base: u64,
        ram: &mut Mapping,
    ) -> Result<NetWriteOutcome> {
        let mut dirty_pages = Vec::new();
        let v = val as u32;
        match offset {
            REG_DEVICE_FEATURES_SEL => self.device_features_sel = v,
            REG_DRIVER_FEATURES => {
                if self.driver_features_sel == 0 {
                    self.driver_features =
                        (self.driver_features & !0xffff_ffff) | u64::from(v);
                } else if self.driver_features_sel == 1 {
                    self.driver_features =
                        (self.driver_features & 0xffff_ffff) | (u64::from(v) << 32);
                }
            }
            REG_DRIVER_FEATURES_SEL => self.driver_features_sel = v,
            REG_QUEUE_SEL => self.queue_sel = v,
            REG_QUEUE_NUM => {
                if let Some(q) = self.queues.get_mut(self.queue_sel as usize) {
                    q.num = v.min(QUEUE_NUM_MAX);
                }
            }
            REG_QUEUE_READY => {
                if let Some(q) = self.queues.get_mut(self.queue_sel as usize) {
                    q.ready = v != 0;
                }
            }
            REG_QUEUE_DESC_LOW => set_low(&mut self.queues, self.queue_sel, |q| &mut q.desc_addr, v),
            REG_QUEUE_DESC_HIGH => {
                set_high(&mut self.queues, self.queue_sel, |q| &mut q.desc_addr, v);
            }
            REG_QUEUE_DRIVER_LOW => {
                set_low(&mut self.queues, self.queue_sel, |q| &mut q.driver_addr, v);
            }
            REG_QUEUE_DRIVER_HIGH => {
                set_high(&mut self.queues, self.queue_sel, |q| &mut q.driver_addr, v);
            }
            REG_QUEUE_DEVICE_LOW => {
                set_low(&mut self.queues, self.queue_sel, |q| &mut q.device_addr, v);
            }
            REG_QUEUE_DEVICE_HIGH => {
                set_high(&mut self.queues, self.queue_sel, |q| &mut q.device_addr, v);
            }
            REG_QUEUE_NOTIFY => {
                if v == 1 {
                    self.process_tx(now_ns, ram_base, ram, &mut dirty_pages)?;
                } else if v == 0
                    && self.driver_ready()
                    && self.event_idx_enabled()
                    && self.queues[0].is_valid(QUEUE_NUM_MAX)
                {
                    preflight_event_idx(&self.queues[0], QUEUE_NUM_MAX, ram_base, ram)?;
                    write_avail_event(
                        &self.queues[0],
                        QUEUE_NUM_MAX,
                        self.queues[0].next_avail.wrapping_sub(1),
                        ram_base,
                        ram,
                        &mut dirty_pages,
                    )?;
                }
            }
            REG_INTERRUPT_ACK => {
                self.interrupt_status &= !v;
            }
            REG_STATUS => {
                if v == 0 {
                    self.reset();
                } else if (v & STATUS_FEATURES_OK) != 0
                    && !validate_net_driver_features(self.driver_features, self.fast_path)
                {
                    self.status = v & !STATUS_FEATURES_OK;
                } else {
                    self.status = v;
                }
            }
            _ => {}
        }
        Ok(NetWriteOutcome {
            irq_level: self.interrupt_status != 0,
            dirty_pages,
        })
    }

    fn process_tx(
        &mut self,
        now_ns: u64,
        ram_base: u64,
        ram: &mut Mapping,
        dirty: &mut Vec<usize>,
    ) -> Result<()> {
        if !self.driver_ready() || !self.queues[1].is_valid(QUEUE_NUM_MAX) {
            return Ok(());
        }
        let use_event_idx = self.event_idx_enabled();
        let allow_indirect = self.indirect_desc_enabled();
        let allow_csum = self.host_csum_enabled();
        let allow_tso4 = self.host_tso4_enabled();
        if use_event_idx {
            preflight_event_idx(&self.queues[1], QUEUE_NUM_MAX, ram_base, ram)?;
        }
        let pending = check_avail_pending(&self.queues[1], QUEUE_NUM_MAX, ram_base, ram)?;
        if pending == 0 {
            if use_event_idx {
                write_avail_event(
                    &self.queues[1],
                    QUEUE_NUM_MAX,
                    self.queues[1].next_avail,
                    ram_base,
                    ram,
                    dirty,
                )?;
            }
            return Ok(());
        }

        // Stage phase: validate all pending TX descriptor chains and used-ring
        // entries before mutating tx_queue or guest RAM.
        let mut staged = Vec::with_capacity(usize::from(pending));
        for i in 0..pending {
            let avail_idx = self.queues[1].next_avail.wrapping_add(i);
            let head = read_avail_head(&self.queues[1], QUEUE_NUM_MAX, avail_idx, ram_base, ram)?;
            let chain = walk_chain_with_indirect(
                &self.queues[1],
                QUEUE_NUM_MAX,
                head,
                allow_indirect,
                ram_base,
                ram,
            )?;
            let pkt = read_chain_readable(&chain, MAX_TX_PACKET_BYTES, ram_base, ram)?;
            preflight_push_used_at(&self.queues[1], QUEUE_NUM_MAX, i, ram_base, ram)?;
            staged.push((head, pkt));
        }

        // Commit phase.
        let old_used = self.queues[1].next_used;
        for (head, pkt) in staged {
            self.queues[1].next_avail = self.queues[1].next_avail.wrapping_add(1);
            if pkt.len() > VIRTIO_NET_HDR_LEN {
                let hdr = &pkt[..VIRTIO_NET_HDR_LEN];
                let frame = pkt[VIRTIO_NET_HDR_LEN..].to_vec();
                if self.fast_path {
                    emit_normalized_tx_frames(
                        now_ns,
                        hdr,
                        frame,
                        allow_csum,
                        allow_tso4,
                        &mut self.tx_queue,
                    );
                } else {
                    self.tx_queue.push_back((now_ns, frame));
                }
            }
            push_used(&mut self.queues[1], QUEUE_NUM_MAX, head, 0, ram_base, ram, dirty)?;
        }

        let should_irq = if use_event_idx {
            write_avail_event(
                &self.queues[1],
                QUEUE_NUM_MAX,
                self.queues[1].next_avail,
                ram_base,
                ram,
                dirty,
            )?;
            let used_event = read_used_event(&self.queues[1], QUEUE_NUM_MAX, ram_base, ram)?;
            vring_need_event(used_event, self.queues[1].next_used, old_used)
        } else {
            true
        };
        if should_irq {
            self.interrupt_status |= INT_VRING;
        }
        Ok(())
    }
}

/// Copies `len` bytes starting at `start_off` from the logical concatenation
/// `a ++ b` (optionally overriding 2 bytes at `patch` in logical coordinates)
/// into the writable descriptors of `chain`. Callers must preflight `chain`
/// via [`writable_capacity`] first.
#[allow(
    clippy::too_many_arguments,
    reason = "scatter-gather write across two source slices with optional 2-byte checksum seed patch"
)]
fn write_chain_from_two_slices(
    chain: &[Desc],
    a: &[u8],
    b: &[u8],
    patch: Option<(usize, [u8; 2])>,
    start_off: usize,
    len: usize,
    ram_base: u64,
    ram: &mut Mapping,
    dirty: &mut Vec<usize>,
) -> Result<()> {
    let mut logical = start_off;
    let end = start_off + len;
    for d in chain {
        if logical >= end {
            break;
        }
        if (d.flags & VRING_DESC_F_WRITE) == 0 || d.len == 0 {
            continue;
        }
        let d_start_logical = logical;
        let mut dst_off = 0usize;
        let d_len = (d.len as usize).min(end - logical);
        let dst = gpa_slice_mut(ram, ram_base, d.addr, d_len)?;
        while dst_off < d_len {
            let take = d_len - dst_off;
            if logical < a.len() {
                let n = take.min(a.len() - logical);
                dst[dst_off..dst_off + n].copy_from_slice(&a[logical..logical + n]);
                logical += n;
                dst_off += n;
            } else {
                let b_off = logical - a.len();
                let n = take.min(b.len() - b_off);
                dst[dst_off..dst_off + n].copy_from_slice(&b[b_off..b_off + n]);
                logical += n;
                dst_off += n;
            }
        }
        if let Some((p_off, p_bytes)) = patch {
            for (idx, &byte) in p_bytes.iter().enumerate() {
                let target = p_off + idx;
                if target >= d_start_logical && target < d_start_logical + d_len {
                    dst[target - d_start_logical] = byte;
                }
            }
        }
        record_dirty(dirty, ram_base, d.addr, d_len);
    }
    Ok(())
}

#[derive(Clone, Copy, Debug)]
struct Tso4Meta {
    ihl: usize,
    tcp_hdr_len: usize,
    ip_tot_len: usize,
    hdr_len: usize,
    gso_size: usize,
    csum_start: usize,
}

fn parse_ipv4_tcp_gso(frame: &[u8]) -> Option<Tso4Meta> {
    if frame.len() < 14 + 20 + 20 {
        return None;
    }
    if frame[12] != 0x08 || frame[13] != 0x00 {
        return None;
    }
    if (frame[14] >> 4) != 4 {
        return None;
    }
    let ihl = usize::from(frame[14] & 0x0f) * 4;
    if ihl < 20 || 14 + ihl + 20 > frame.len() {
        return None;
    }
    if frame[23] != 6 {
        return None;
    }
    let ip_tot_len = usize::from(u16::from_be_bytes([frame[16], frame[17]]));
    if ip_tot_len < ihl + 20 || 14 + ip_tot_len > frame.len() {
        return None;
    }
    let csum_start = 14 + ihl;
    let tcp_hdr_len = usize::from(frame[csum_start + 12] >> 4) * 4;
    if tcp_hdr_len < 20 || ihl + tcp_hdr_len >= ip_tot_len {
        return None;
    }
    let hdr_len = csum_start + tcp_hdr_len;
    let gso_size = 1500usize.saturating_sub(ihl + tcp_hdr_len).max(536);
    Some(Tso4Meta {
        ihl,
        tcp_hdr_len,
        ip_tot_len,
        hdr_len,
        gso_size,
        csum_start,
    })
}

fn ones_complement_sum(data: &[u8]) -> u32 {
    let mut sum = 0u32;
    let (chunks, rem) = data.as_chunks::<2>();
    for &c in chunks {
        sum += u32::from(u16::from_be_bytes(c));
    }
    if let Some(&b) = rem.first() {
        sum += u32::from(b) << 8;
    }
    sum
}

fn fold_ones_complement(mut sum: u32) -> u16 {
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn ip_packet_end(frame: &[u8]) -> Option<usize> {
    if frame.len() < 14 {
        return None;
    }
    match u16::from_be_bytes([frame[12], frame[13]]) {
        0x0800 if frame.len() >= 34 && (frame[14] >> 4) == 4 => {
            let tot = usize::from(u16::from_be_bytes([frame[16], frame[17]]));
            let end = 14usize.checked_add(tot)?;
            (tot >= 20 && end <= frame.len()).then_some(end)
        }
        0x86dd if frame.len() >= 54 && (frame[14] >> 4) == 6 => {
            let plen = usize::from(u16::from_be_bytes([frame[18], frame[19]]));
            let end = 54usize.checked_add(plen)?;
            (end <= frame.len()).then_some(end)
        }
        _ => None,
    }
}

fn is_udp_frame(frame: &[u8]) -> bool {
    if frame.len() < 14 {
        return false;
    }
    match u16::from_be_bytes([frame[12], frame[13]]) {
        0x0800 if frame.len() >= 34 && (frame[14] >> 4) == 4 => frame[23] == 17,
        0x86dd if frame.len() >= 54 && (frame[14] >> 4) == 6 => frame[20] == 17,
        _ => false,
    }
}

/// Completes a VirtIO `VIRTIO_NET_HDR_F_NEEDS_CSUM` partial checksum in place
/// for a non-GSO Ethernet frame.
fn complete_partial_checksum(frame: &mut [u8], csum_start: usize, csum_offset: usize) {
    let end = ip_packet_end(frame).unwrap_or(frame.len()).min(frame.len());
    let Some(csum_pos) = csum_start.checked_add(csum_offset) else {
        return;
    };
    if csum_start >= end || csum_pos + 2 > end {
        return;
    }
    let mut csum = fold_ones_complement(ones_complement_sum(&frame[csum_start..end]));
    if csum == 0 && is_udp_frame(frame) {
        csum = 0xffff;
    }
    frame[csum_pos..csum_pos + 2].copy_from_slice(&csum.to_be_bytes());
}

/// Computes the non-inverted 16-bit IPv4 TCP pseudo-header sum (including
/// `tcp_len = ip_tot_len - ihl`) required by VirtIO 1.2 §5.1.6.4.1 so
/// completing the checksum from `csum_start` yields a valid full TCP checksum.
fn ipv4_tcp_pseudo_checksum(frame: &[u8], ihl: usize, ip_tot_len: usize) -> u16 {
    let tcp_len = (ip_tot_len - ihl) as u16;
    let mut sum = 0u32;
    sum += u32::from(u16::from_be_bytes([frame[26], frame[27]]));
    sum += u32::from(u16::from_be_bytes([frame[28], frame[29]]));
    sum += u32::from(u16::from_be_bytes([frame[30], frame[31]]));
    sum += u32::from(u16::from_be_bytes([frame[32], frame[33]]));
    sum += 6u32;
    sum += u32::from(tcp_len);
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    sum as u16
}

/// Computes and writes the full IPv4 TCP checksum for an Ethernet/IPv4/TCP frame.
fn write_ipv4_tcp_checksum(frame: &mut [u8], ihl: usize, ip_tot_len: usize) {
    let tcp_start = 14 + ihl;
    let tcp_end = 14 + ip_tot_len;
    if tcp_start + 20 > tcp_end || tcp_end > frame.len() {
        return;
    }
    frame[tcp_start + 16] = 0;
    frame[tcp_start + 17] = 0;
    let mut sum = u32::from(ipv4_tcp_pseudo_checksum(frame, ihl, ip_tot_len));
    sum += ones_complement_sum(&frame[tcp_start..tcp_end]);
    let csum = fold_ones_complement(sum);
    frame[tcp_start + 16..tcp_start + 18].copy_from_slice(&csum.to_be_bytes());
}

/// Normalizes a fast-path guest TX Ethernet frame according to its 12-byte
/// `virtio_net_hdr_v1` and pushes one or more frames onto `out`:
/// - Non-GSO frames with `NEEDS_CSUM` (when `VIRTIO_NET_F_CSUM` was accepted)
///   get their L4 checksum completed in place.
/// - IPv4 TSO4 super-frames (when `VIRTIO_NET_F_HOST_TSO4` was accepted) whose
///   `gso_size` matches standard 1500-byte Ethernet MTU and `len > 1514` stay
///   intact for zero-copy GSO delivery through `NetSwitch` (with their TCP
///   checksum field seeded to the VirtIO 1.2 §5.1.6.4.1 pseudo-header sum
///   including full `tcp_len`). Note that `NetSwitch` applies link delay,
///   drop, and duplication decisions per coalesced super-frame as an
///   intentional performance tradeoff for `cluster explore`.
/// - TSO4 frames with a custom/smaller `gso_size` or total length `<= 1514`
///   are segmented at TX using the exact requested `gso_size` so MSS semantics
///   are never lost.
fn emit_normalized_tx_frames(
    now_ns: u64,
    hdr: &[u8],
    mut frame: Vec<u8>,
    allow_csum: bool,
    allow_tso4: bool,
    out: &mut VecDeque<(u64, Vec<u8>)>,
) {
    let flags = hdr[0];
    let gso_type = hdr[1] & VIRTIO_NET_HDR_GSO_TYPE_MASK;
    if gso_type == VIRTIO_NET_HDR_GSO_TCPV4 && allow_tso4 {
        let req_gso_size = usize::from(u16::from_le_bytes([hdr[4], hdr[5]]));
        if frame.len() >= 34
            && frame.len() <= 14 + 65_535
            && frame[12] == 0x08
            && frame[13] == 0x00
            && (frame[14] >> 4) == 4
        {
            let ihl = usize::from(frame[14] & 0x0f) * 4;
            if ihl >= 20 && 14 + ihl <= frame.len() && u16::from_be_bytes([frame[16], frame[17]]) == 0
            {
                let tot = (frame.len() - 14) as u16;
                frame[16..18].copy_from_slice(&tot.to_be_bytes());
                frame[24] = 0;
                frame[25] = 0;
                let ip_csum = fold_ones_complement(ones_complement_sum(&frame[14..14 + ihl]));
                frame[24..26].copy_from_slice(&ip_csum.to_be_bytes());
            }
        }
        if req_gso_size > 0
            && let Some(tso) = parse_ipv4_tcp_gso(&frame)
        {
            if req_gso_size != tso.gso_size || frame.len() <= ETH_MTU_FRAME_LEN {
                if let Some(segs) = segment_tso4_frame_with_mss(&frame, req_gso_size) {
                    for seg in segs {
                        out.push_back((now_ns, seg));
                    }
                    return;
                }
            } else {
                // Keep the 64 KiB super-frame intact with VirtIO 1.2 §5.1.6.4.1
                // pseudo-header seed (including full tcp_len).
                let pseudo = ipv4_tcp_pseudo_checksum(&frame, tso.ihl, tso.ip_tot_len);
                frame[tso.csum_start + 16..tso.csum_start + 18]
                    .copy_from_slice(&pseudo.to_be_bytes());
                out.push_back((now_ns, frame));
                return;
            }
        }
        out.push_back((now_ns, frame));
    } else if gso_type == VIRTIO_NET_HDR_GSO_NONE
        && (flags & VIRTIO_NET_HDR_F_NEEDS_CSUM) != 0
        && allow_csum
    {
        let csum_start = usize::from(u16::from_le_bytes([hdr[6], hdr[7]]));
        let csum_offset = usize::from(u16::from_le_bytes([hdr[8], hdr[9]]));
        complete_partial_checksum(&mut frame, csum_start, csum_offset);
        out.push_back((now_ns, frame));
    } else {
        out.push_back((now_ns, frame));
    }
}

/// Segments an IPv4 TCP TSO4 frame into MSS-sized Ethernet/IPv4/TCP segments
/// with valid IPv4 header checksums and full TCP checksums using `mss`.
pub fn segment_tso4_frame_with_mss(frame: &[u8], mss: usize) -> Option<Vec<Vec<u8>>> {
    if mss == 0 {
        return None;
    }
    let tso = parse_ipv4_tcp_gso(frame)?;
    let payload = &frame[tso.hdr_len..14 + tso.ip_tot_len];
    if payload.is_empty() {
        return None;
    }
    let orig_ip_id = u16::from_be_bytes([frame[18], frame[19]]);
    let orig_seq = u32::from_be_bytes([
        frame[tso.csum_start + 4],
        frame[tso.csum_start + 5],
        frame[tso.csum_start + 6],
        frame[tso.csum_start + 7],
    ]);
    let orig_flags = frame[tso.csum_start + 13];
    let total_chunks = payload.len().div_ceil(mss);
    let mut out = Vec::with_capacity(total_chunks);
    let mut payload_off = 0usize;
    for (idx, chunk) in payload.chunks(mss).enumerate() {
        let seg_ip_tot = tso.ihl + tso.tcp_hdr_len + chunk.len();
        let mut seg = Vec::with_capacity(14 + seg_ip_tot);
        seg.extend_from_slice(&frame[..tso.hdr_len]);
        seg.extend_from_slice(chunk);

        // Update IPv4 total length, identification, and header checksum.
        seg[16..18].copy_from_slice(&(seg_ip_tot as u16).to_be_bytes());
        seg[18..20].copy_from_slice(&orig_ip_id.wrapping_add(idx as u16).to_be_bytes());
        seg[24] = 0;
        seg[25] = 0;
        let ip_csum = fold_ones_complement(ones_complement_sum(&seg[14..14 + tso.ihl]));
        seg[24..26].copy_from_slice(&ip_csum.to_be_bytes());

        // Update TCP sequence number, flags (CWR only on first, FIN/PSH only on
        // last), and full TCP checksum.
        let seq = orig_seq.wrapping_add(payload_off as u32);
        seg[tso.csum_start + 4..tso.csum_start + 8].copy_from_slice(&seq.to_be_bytes());
        let mut flags = orig_flags;
        if idx > 0 {
            flags &= !0x80; // clear CWR
        }
        if idx + 1 < total_chunks {
            flags &= !(0x01 | 0x08); // clear FIN and PSH
        }
        seg[tso.csum_start + 13] = flags;
        write_ipv4_tcp_checksum(&mut seg, tso.ihl, seg_ip_tot);

        out.push(seg);
        payload_off += chunk.len();
    }
    Some(out)
}

/// Segments an oversized IPv4 TCP TSO4 super-frame (`> 1514` bytes) into
/// standard `<= 1514`-byte Ethernet/IPv4/TCP segments with valid IPv4 header
/// checksums and full TCP checksums (for non-TSO peers and `.pcap` export).
///
/// Returns `None` for normal (`<= 1514` byte) or non-IPv4/TCP frames.
pub fn segment_tso4_frame(frame: &[u8]) -> Option<Vec<Vec<u8>>> {
    if frame.len() <= ETH_MTU_FRAME_LEN {
        return None;
    }
    let tso = parse_ipv4_tcp_gso(frame)?;
    segment_tso4_frame_with_mss(frame, tso.gso_size)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::virtio_mmio::{VRING_DESC_F_NEXT, VRING_DESC_F_WRITE};

    #[test]
    fn virtio_net_rx_tx_and_snapshot_roundtrip() {
        let mac = [0x02, 0x52, 0x57, 0x00, 0x00, 0x05];
        let mut dev = VirtioNet::new(mac);
        assert_eq!(dev.read(REG_MAGIC, 4), u64::from(VIRTIO_MMIO_MAGIC));
        assert_eq!(dev.read(REG_DEVICE_ID, 4), u64::from(VIRTIO_ID_NET));
        assert_eq!(dev.read(REG_CONFIG_BASE, 4), 0x0057_5202);
        assert_eq!(dev.read(REG_CONFIG_BASE + 4, 2), 0x0500);

        let mut ram = Mapping::anonymous(65536).unwrap();
        // Set up RX queue (queue 0) at 0x1000..0x4000.
        dev.write(REG_QUEUE_SEL, 0, 0, 0, &mut ram).unwrap();
        dev.write(REG_QUEUE_NUM, 8, 0, 0, &mut ram).unwrap();
        dev.write(REG_QUEUE_DESC_LOW, 0x1000, 0, 0, &mut ram).unwrap();
        dev.write(REG_QUEUE_DRIVER_LOW, 0x2000, 0, 0, &mut ram).unwrap();
        dev.write(REG_QUEUE_DEVICE_LOW, 0x3000, 0, 0, &mut ram).unwrap();
        dev.write(REG_QUEUE_READY, 1, 0, 0, &mut ram).unwrap();

        // Populate descriptor 0: writable 2048 bytes at 0x4000.
        let s = ram.as_mut_slice();
        s[0x1000..0x1008].copy_from_slice(&0x4000u64.to_le_bytes());
        s[0x1008..0x100c].copy_from_slice(&2048u32.to_le_bytes());
        s[0x100c..0x100e].copy_from_slice(&VRING_DESC_F_WRITE.to_le_bytes());
        s[0x2002..0x2004].copy_from_slice(&1u16.to_le_bytes());
        s[0x2004..0x2006].copy_from_slice(&0u16.to_le_bytes());

        let frame = vec![0xaa; 60];
        let (delivered, outcome) = dev.push_rx_frame(&frame, 0, &mut ram).unwrap();
        assert!(delivered);
        assert!(outcome.irq_level);
        assert!(!outcome.dirty_pages.is_empty());
        assert_eq!(&ram.as_slice()[0x4000..0x400c], &[0u8; 12]);
        assert_eq!(&ram.as_slice()[0x400c..0x400c + 60], frame.as_slice());

        let snap = dev.snapshot();
        let mut dev2 = VirtioNet::default();
        dev2.restore(&snap);
        assert_eq!(dev2.snapshot(), snap);
    }

    #[test]
    fn short_rx_buffer_does_not_corrupt_ram_or_wedge_queue() {
        let mut dev = VirtioNet::new([0x02, 0x52, 0x57, 0x00, 0x00, 0x05]);
        let mut ram = Mapping::anonymous(65536).unwrap();
        dev.write(REG_QUEUE_SEL, 0, 0, 0, &mut ram).unwrap();
        dev.write(REG_QUEUE_NUM, 8, 0, 0, &mut ram).unwrap();
        dev.write(REG_QUEUE_DESC_LOW, 0x1000, 0, 0, &mut ram).unwrap();
        dev.write(REG_QUEUE_DRIVER_LOW, 0x2000, 0, 0, &mut ram).unwrap();
        dev.write(REG_QUEUE_DEVICE_LOW, 0x3000, 0, 0, &mut ram).unwrap();
        dev.write(REG_QUEUE_READY, 1, 0, 0, &mut ram).unwrap();

        let s = ram.as_mut_slice();
        // Sentinel fill on buffer 0 (only 16 bytes, too small for 12B hdr + 60B frame).
        s[0x4000..0x4010].fill(0x55);
        s[0x1000..0x1008].copy_from_slice(&0x4000u64.to_le_bytes());
        s[0x1008..0x100c].copy_from_slice(&16u32.to_le_bytes());
        s[0x100c..0x100e].copy_from_slice(&VRING_DESC_F_WRITE.to_le_bytes());
        // Descriptor 1: valid 2048-byte buffer at 0x5000.
        s[0x1010..0x1018].copy_from_slice(&0x5000u64.to_le_bytes());
        s[0x1018..0x101c].copy_from_slice(&2048u32.to_le_bytes());
        s[0x101c..0x101e].copy_from_slice(&VRING_DESC_F_WRITE.to_le_bytes());
        // Post both descriptors in avail ring.
        s[0x2002..0x2004].copy_from_slice(&2u16.to_le_bytes());
        s[0x2004..0x2006].copy_from_slice(&0u16.to_le_bytes());
        s[0x2006..0x2008].copy_from_slice(&1u16.to_le_bytes());

        let frame = vec![0xbb; 60];
        let (delivered, outcome) = dev.push_rx_frame(&frame, 0, &mut ram).unwrap();
        assert!(delivered, "RX queue wedged on short descriptor instead of advancing");
        assert_eq!(
            &ram.as_slice()[0x4000..0x4010],
            &[0x55; 16],
            "short descriptor buffer was partially overwritten"
        );
        assert_eq!(&ram.as_slice()[0x500c..0x500c + 60], frame.as_slice());
        assert!(!outcome.dirty_pages.is_empty());
    }

    #[test]
    fn tx_rejects_cyclic_and_oob_descriptors() {
        let mut dev = VirtioNet::new([0x02, 0x52, 0x57, 0x00, 0x00, 0x05]);
        let mut ram = Mapping::anonymous(65536).unwrap();
        dev.write(REG_QUEUE_SEL, 1, 0, 0, &mut ram).unwrap();
        dev.write(REG_QUEUE_NUM, 8, 0, 0, &mut ram).unwrap();
        dev.write(REG_QUEUE_DESC_LOW, 0x1000, 0, 0, &mut ram).unwrap();
        dev.write(REG_QUEUE_DRIVER_LOW, 0x2000, 0, 0, &mut ram).unwrap();
        dev.write(REG_QUEUE_DEVICE_LOW, 0x3000, 0, 0, &mut ram).unwrap();
        dev.write(REG_QUEUE_READY, 1, 0, 0, &mut ram).unwrap();

        // Self-cyclic descriptor 0 -> 0 with VRING_DESC_F_NEXT.
        let s = ram.as_mut_slice();
        s[0x1000..0x1008].copy_from_slice(&0x4000u64.to_le_bytes());
        s[0x1008..0x100c].copy_from_slice(&32u32.to_le_bytes());
        s[0x100c..0x100e].copy_from_slice(&VRING_DESC_F_NEXT.to_le_bytes());
        s[0x100e..0x1010].copy_from_slice(&0u16.to_le_bytes());
        s[0x2002..0x2004].copy_from_slice(&1u16.to_le_bytes());
        s[0x2004..0x2006].copy_from_slice(&0u16.to_le_bytes());

        let res = dev.write(REG_QUEUE_NOTIFY, 1, 100, 0, &mut ram);
        assert!(res.is_err(), "cyclic TX descriptor chain must be rejected");
        assert!(dev.take_tx_frames().is_empty());
    }

    fn write_desc(
        ram: &mut Mapping,
        base: u64,
        idx: u16,
        addr: u64,
        len: u32,
        flags: u16,
        next: u16,
    ) {
        let off = base as usize + usize::from(idx) * 16;
        let s = ram.as_mut_slice();
        s[off..off + 8].copy_from_slice(&addr.to_le_bytes());
        s[off + 8..off + 12].copy_from_slice(&len.to_le_bytes());
        s[off + 12..off + 14].copy_from_slice(&flags.to_le_bytes());
        s[off + 14..off + 16].copy_from_slice(&next.to_le_bytes());
    }

    fn build_ipv4_tcp_frame(payload: &[u8], partial_len_zero: bool) -> Vec<u8> {
        let ihl = 20usize;
        let tcp_hdr_len = 20usize;
        let ip_tot_len = ihl + tcp_hdr_len + payload.len();
        let mut f = vec![0u8; 14 + ip_tot_len];
        // Ethernet header
        f[0..6].copy_from_slice(&[0x02, 0x52, 0x57, 0x00, 0x00, 0x02]);
        f[6..12].copy_from_slice(&[0x02, 0x52, 0x57, 0x00, 0x00, 0x01]);
        f[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
        // IPv4 header
        f[14] = 0x45;
        f[16..18].copy_from_slice(&(ip_tot_len as u16).to_be_bytes());
        f[18..20].copy_from_slice(&0x1000u16.to_be_bytes());
        f[22] = 64;
        f[23] = 6; // TCP
        f[26..30].copy_from_slice(&[10, 0, 0, 1]);
        f[30..34].copy_from_slice(&[10, 0, 0, 2]);
        let ip_csum = fold_ones_complement(ones_complement_sum(&f[14..34]));
        f[24..26].copy_from_slice(&ip_csum.to_be_bytes());
        // TCP header
        f[34..36].copy_from_slice(&12345u16.to_be_bytes());
        f[36..38].copy_from_slice(&8080u16.to_be_bytes());
        f[38..42].copy_from_slice(&0x0102_0304u32.to_be_bytes());
        f[46] = (tcp_hdr_len as u8 / 4) << 4;
        f[47] = 0x19; // FIN | PSH | ACK
        f[48..50].copy_from_slice(&65535u16.to_be_bytes());
        f[54..].copy_from_slice(payload);
        // Non-inverted pseudo-header checksum at tcp[16..18] (Linux CHECKSUM_PARTIAL).
        let pseudo_len = if partial_len_zero {
            0u16
        } else {
            (tcp_hdr_len + payload.len()) as u16
        };
        let mut sum = 0u32;
        sum += u32::from(u16::from_be_bytes([10, 0]));
        sum += u32::from(u16::from_be_bytes([0, 1]));
        sum += u32::from(u16::from_be_bytes([10, 0]));
        sum += u32::from(u16::from_be_bytes([0, 2]));
        sum += 6u32;
        sum += u32::from(pseudo_len);
        while (sum >> 16) != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        f[50..52].copy_from_slice(&(sum as u16).to_be_bytes());
        f
    }

    fn verify_ipv4_tcp_checksum(frame: &[u8]) -> bool {
        let ihl = usize::from(frame[14] & 0x0f) * 4;
        let ip_tot_len = usize::from(u16::from_be_bytes([frame[16], frame[17]]));
        if fold_ones_complement(ones_complement_sum(&frame[14..14 + ihl])) != 0 {
            return false;
        }
        let tcp_len = (ip_tot_len - ihl) as u16;
        let mut sum = 0u32;
        sum += u32::from(u16::from_be_bytes([frame[26], frame[27]]));
        sum += u32::from(u16::from_be_bytes([frame[28], frame[29]]));
        sum += u32::from(u16::from_be_bytes([frame[30], frame[31]]));
        sum += u32::from(u16::from_be_bytes([frame[32], frame[33]]));
        sum += 6u32;
        sum += u32::from(tcp_len);
        sum += ones_complement_sum(&frame[14 + ihl..14 + ip_tot_len]);
        fold_ones_complement(sum) == 0
    }

    #[test]
    fn tx_completes_partial_checksum_and_segments_custom_mss_tso4() {
        // Non-GSO partial checksum (odd-length TCP payload).
        let payload = b"hello virtio csum!";
        let frame = build_ipv4_tcp_frame(payload, false);
        let mut hdr = [0u8; VIRTIO_NET_HDR_LEN];
        hdr[0] = VIRTIO_NET_HDR_F_NEEDS_CSUM;
        hdr[1] = VIRTIO_NET_HDR_GSO_NONE;
        hdr[6..8].copy_from_slice(&34u16.to_le_bytes());
        hdr[8..10].copy_from_slice(&16u16.to_le_bytes());
        let mut out = VecDeque::new();
        emit_normalized_tx_frames(10, &hdr, frame, true, true, &mut out);
        assert_eq!(out.len(), 1);
        assert!(verify_ipv4_tcp_checksum(&out[0].1));

        // 1,000-byte TSO4 with gso_size=536 must segment into 536 + 464 byte packets.
        let small_tso = build_ipv4_tcp_frame(&[0x77; 1000], true);
        hdr[1] = VIRTIO_NET_HDR_GSO_TCPV4;
        hdr[4..6].copy_from_slice(&536u16.to_le_bytes());
        out.clear();
        emit_normalized_tx_frames(20, &hdr, small_tso, true, true, &mut out);
        assert_eq!(out.len(), 2);
        assert_eq!(out[0].1.len(), 54 + 536);
        assert_eq!(out[1].1.len(), 54 + 464);
        assert!(verify_ipv4_tcp_checksum(&out[0].1));
        assert!(verify_ipv4_tcp_checksum(&out[1].1));
        assert_eq!(out[0].1[47] & (0x01 | 0x08), 0);
        assert_eq!(out[1].1[47] & 0x19, 0x19);

        // 3,000-byte TSO4 with custom gso_size=536 must preserve 536-byte MSS on TX.
        let custom_tso = build_ipv4_tcp_frame(&[0x33; 3000], true);
        out.clear();
        emit_normalized_tx_frames(30, &hdr, custom_tso, true, true, &mut out);
        assert_eq!(out.len(), 3000usize.div_ceil(536));
        for seg in &out {
            assert!(seg.1.len() <= 54 + 536);
            assert!(verify_ipv4_tcp_checksum(&seg.1));
        }
    }

    #[test]
    fn tso4_mrg_rxbuf_event_idx_indirect_and_pcap_segmentation() {
        let mut ram = Mapping::anonymous(256 * 1024).unwrap();
        let mut dev = VirtioNet::with_fast_path([0x02, 0x52, 0x57, 0x00, 0x00, 0x01], true);

        let offered = dev.read(REG_DEVICE_FEATURES, 4) as u32;
        assert_eq!(offered, OFFERED_FAST_FEATURES_LOW);
        assert_eq!(dev.read(REG_CONFIG_BASE + 10, 2), u64::from(ETH_MTU));

        // Negotiate all fast-path features.
        dev.write(REG_DRIVER_FEATURES_SEL, 0, 0, 0, &mut ram).unwrap();
        dev.write(REG_DRIVER_FEATURES, u64::from(offered), 0, 0, &mut ram)
            .unwrap();
        dev.write(REG_DRIVER_FEATURES_SEL, 1, 0, 0, &mut ram).unwrap();
        dev.write(
            REG_DRIVER_FEATURES,
            u64::from(VIRTIO_F_VERSION_1_HIGH),
            0,
            0,
            &mut ram,
        )
        .unwrap();
        dev.write(
            REG_STATUS,
            u64::from(STATUS_FEATURES_OK | STATUS_DRIVER_OK),
            0,
            0,
            &mut ram,
        )
        .unwrap();
        assert_ne!(dev.read(REG_STATUS, 4) as u32 & STATUS_FEATURES_OK, 0);

        // Set up RX queue (q0, size 32) at 0x1000/0x2000/0x3000 and TX queue (q1, size 16) at 0x4000/0x5000/0x6000.
        for (qsel, qnum, d, dr, dv) in [
            (0u64, 32u64, 0x1000u64, 0x2000u64, 0x3000u64),
            (1u64, 16u64, 0x4000u64, 0x5000u64, 0x6000u64),
        ] {
            dev.write(REG_QUEUE_SEL, qsel, 0, 0, &mut ram).unwrap();
            dev.write(REG_QUEUE_NUM, qnum, 0, 0, &mut ram).unwrap();
            dev.write(REG_QUEUE_DESC_LOW, d, 0, 0, &mut ram).unwrap();
            dev.write(REG_QUEUE_DRIVER_LOW, dr, 0, 0, &mut ram).unwrap();
            dev.write(REG_QUEUE_DEVICE_LOW, dv, 0, 0, &mut ram).unwrap();
            dev.write(REG_QUEUE_READY, 1, 0, 0, &mut ram).unwrap();
        }

        // Initial RX kick suppresses future RX refill kicks via avail_event = 0xFFFF.
        dev.write(REG_QUEUE_NOTIFY, 0, 0, 0, &mut ram).unwrap();
        let rx_avail_ev_off = 0x3000 + 4 + 32 * 8;
        assert_eq!(
            u16::from_le_bytes([
                ram.as_slice()[rx_avail_ev_off],
                ram.as_slice()[rx_avail_ev_off + 1]
            ]),
            u16::MAX
        );

        // Transmit a 10,000-byte TSO4 super-frame via an indirect descriptor table,
        // with TX used_event = 5 (suppresses TX IRQ for used 0 -> 1).
        let payload: Vec<u8> = (0..10_000usize).map(|i| (i & 0xff) as u8).collect();
        let tso_frame = build_ipv4_tcp_frame(&payload, true);
        let mut tx_hdr = [0u8; VIRTIO_NET_HDR_LEN];
        tx_hdr[0] = VIRTIO_NET_HDR_F_NEEDS_CSUM;
        tx_hdr[1] = VIRTIO_NET_HDR_GSO_TCPV4;
        tx_hdr[2..4].copy_from_slice(&54u16.to_le_bytes());
        tx_hdr[4..6].copy_from_slice(&1460u16.to_le_bytes());
        tx_hdr[6..8].copy_from_slice(&34u16.to_le_bytes());
        tx_hdr[8..10].copy_from_slice(&16u16.to_le_bytes());

        ram.as_mut_slice()[0x10000..0x10000 + 12].copy_from_slice(&tx_hdr);
        ram.as_mut_slice()[0x11000..0x11000 + tso_frame.len()].copy_from_slice(&tso_frame);
        write_desc(&mut ram, 0x0f000, 0, 0x10000, 12, VRING_DESC_F_NEXT, 1);
        write_desc(&mut ram, 0x0f000, 1, 0x11000, tso_frame.len() as u32, 0, 0);
        write_desc(
            &mut ram,
            0x4000,
            0,
            0x0f000,
            32,
            crate::virtio_mmio::VRING_DESC_F_INDIRECT,
            0,
        );
        ram.as_mut_slice()[0x5002..0x5004].copy_from_slice(&1u16.to_le_bytes());
        ram.as_mut_slice()[0x5004..0x5006].copy_from_slice(&0u16.to_le_bytes());
        let tx_used_ev_off = 0x5000 + 4 + 16 * 2;
        ram.as_mut_slice()[tx_used_ev_off..tx_used_ev_off + 2]
            .copy_from_slice(&5u16.to_le_bytes());

        let tx_out = dev.write(REG_QUEUE_NOTIFY, 1, 500, 0, &mut ram).unwrap();
        assert!(!tx_out.irq_level, "TX IRQ must be suppressed when used_event=5");
        let tx_avail_ev_off = 0x6000 + 4 + 16 * 8;
        assert_eq!(
            u16::from_le_bytes([
                ram.as_slice()[tx_avail_ev_off],
                ram.as_slice()[tx_avail_ev_off + 1]
            ]),
            1
        );
        let sent = dev.take_tx_frames();
        assert_eq!(sent.len(), 1);
        let mut expected_wire = tso_frame.clone();
        let expected_pseudo = ipv4_tcp_pseudo_checksum(&expected_wire, 20, 20 + 20 + payload.len());
        expected_wire[50..52].copy_from_slice(&expected_pseudo.to_be_bytes());
        assert_eq!(sent[0].1, expected_wire);

        // Post only 2 × 2048-byte RX buffers (4096 < 10066): must NOT deliver or mutate RAM.
        for i in 0..2u16 {
            let buf_gpa = 0x20000 + u64::from(i) * 2048;
            ram.as_mut_slice()[buf_gpa as usize..buf_gpa as usize + 16].fill(0xEE);
            write_desc(&mut ram, 0x1000, i, buf_gpa, 2048, VRING_DESC_F_WRITE, 0);
            let ring_off = 0x2004 + usize::from(i) * 2;
            ram.as_mut_slice()[ring_off..ring_off + 2].copy_from_slice(&i.to_le_bytes());
        }
        ram.as_mut_slice()[0x2002..0x2004].copy_from_slice(&2u16.to_le_bytes());
        let (delivered0, _) = dev.push_rx_frame(&sent[0].1, 0, &mut ram).unwrap();
        assert!(!delivered0, "insufficient mergeable RX buffers must defer cleanly");
        assert_eq!(&ram.as_slice()[0x20000..0x20010], &[0xEE; 16]);
        assert_eq!(dev.snapshot().queues[0].next_avail, 0);

        // Snapshot & restore before posting remaining buffers (6 total × 2048 = 12288 >= 10066).
        let snap = dev.snapshot();
        let mut dev2 = VirtioNet::with_fast_path(snap.mac, true);
        dev2.restore(&snap);
        for i in 2..6u16 {
            let buf_gpa = 0x20000 + u64::from(i) * 2048;
            write_desc(&mut ram, 0x1000, i, buf_gpa, 2048, VRING_DESC_F_WRITE, 0);
            let ring_off = 0x2004 + usize::from(i) * 2;
            ram.as_mut_slice()[ring_off..ring_off + 2].copy_from_slice(&i.to_le_bytes());
        }
        ram.as_mut_slice()[0x2002..0x2004].copy_from_slice(&6u16.to_le_bytes());
        // RX used_event = 0 -> should raise IRQ when used advances 0 -> 5.
        let rx_used_ev_off = 0x2000 + 4 + 32 * 2;
        ram.as_mut_slice()[rx_used_ev_off..rx_used_ev_off + 2]
            .copy_from_slice(&0u16.to_le_bytes());

        let (delivered, rx_out) = dev2.push_rx_frame(&sent[0].1, 0, &mut ram).unwrap();
        assert!(delivered);
        assert!(rx_out.irq_level);
        // 12 + 10054 = 10066 bytes -> ceil(10066 / 2048) = 5 buffers.
        let num_bufs = u16::from_le_bytes([ram.as_slice()[0x2000a], ram.as_slice()[0x2000b]]);
        assert_eq!(num_bufs, 5);
        assert_eq!(ram.as_slice()[0x20000], VIRTIO_NET_HDR_F_NEEDS_CSUM);
        assert_eq!(ram.as_slice()[0x20001], VIRTIO_NET_HDR_GSO_TCPV4);
        assert_eq!(
            u16::from_le_bytes([ram.as_slice()[0x20004], ram.as_slice()[0x20005]]),
            1460
        );
        // Reassemble received bytes from the 5 used buffers and verify exact match.
        let mut reassembled = Vec::new();
        for i in 0..5usize {
            let elem_off = 0x3004 + i * 8;
            let id = u32::from_le_bytes(ram.as_slice()[elem_off..elem_off + 4].try_into().unwrap());
            let len =
                u32::from_le_bytes(ram.as_slice()[elem_off + 4..elem_off + 8].try_into().unwrap())
                    as usize;
            let buf_off = 0x20000 + id as usize * 2048;
            let start = if i == 0 { VIRTIO_NET_HDR_LEN } else { 0 };
            reassembled.extend_from_slice(&ram.as_slice()[buf_off + start..buf_off + len]);
        }
        assert_eq!(reassembled, expected_wire);
        // Completing the partial checksum from csum_start per VirtIO 1.2 §5.1.6.4.1
        // must yield a valid full IPv4 TCP checksum over the entire super-frame.
        let mut completed = reassembled.clone();
        complete_partial_checksum(&mut completed, 34, 16);
        assert!(
            verify_ipv4_tcp_checksum(&completed),
            "RX NEEDS_CSUM seed did not complete to a valid full TCP checksum"
        );
        // RX avail_event tracks next_avail - 1 = 4.
        assert_eq!(
            u16::from_le_bytes([
                ram.as_slice()[rx_avail_ev_off],
                ram.as_slice()[rx_avail_ev_off + 1]
            ]),
            4
        );

        // Verify TSO4 segmentation for .pcap export.
        let segs = segment_tso4_frame(&tso_frame).expect("oversized TSO4 must segment");
        assert_eq!(segs.len(), 10_000usize.div_ceil(1460));
        let mut seg_payload = Vec::new();
        let base_seq = 0x0102_0304u32;
        for (idx, seg) in segs.iter().enumerate() {
            assert!(seg.len() <= ETH_MTU_FRAME_LEN);
            assert!(verify_ipv4_tcp_checksum(seg), "segment {idx} checksum invalid");
            let seq = u32::from_be_bytes(seg[38..42].try_into().unwrap());
            assert_eq!(seq, base_seq.wrapping_add(seg_payload.len() as u32));
            let flags = seg[47];
            if idx + 1 < segs.len() {
                assert_eq!(flags & (0x01 | 0x08), 0, "intermediate segment must clear FIN/PSH");
            } else {
                assert_eq!(flags & 0x19, 0x19, "last segment must preserve FIN|PSH|ACK");
            }
            seg_payload.extend_from_slice(&seg[54..]);
        }
        assert_eq!(seg_payload, payload);
    }

    #[test]
    fn feature_rejection_non_merged_num_buffers_transactional_rx_and_snapshot_validation() {
        let mut ram = Mapping::anonymous(128 * 1024).unwrap();

        // 1. Legacy TX must not mutate NEEDS_CSUM bytes even if guest sets NEEDS_CSUM.
        let mut legacy = VirtioNet::new([0x02, 0x52, 0x57, 0x00, 0x00, 0x01]);
        legacy.write(REG_QUEUE_SEL, 1, 0, 0, &mut ram).unwrap();
        legacy.write(REG_QUEUE_NUM, 8, 0, 0, &mut ram).unwrap();
        legacy.write(REG_QUEUE_DESC_LOW, 0x1000, 0, 0, &mut ram).unwrap();
        legacy.write(REG_QUEUE_DRIVER_LOW, 0x2000, 0, 0, &mut ram).unwrap();
        legacy.write(REG_QUEUE_DEVICE_LOW, 0x3000, 0, 0, &mut ram).unwrap();
        legacy.write(REG_QUEUE_READY, 1, 0, 0, &mut ram).unwrap();
        let raw_frame = build_ipv4_tcp_frame(b"legacy", false);
        let mut hdr = [0u8; VIRTIO_NET_HDR_LEN];
        hdr[0] = VIRTIO_NET_HDR_F_NEEDS_CSUM;
        hdr[6..8].copy_from_slice(&34u16.to_le_bytes());
        hdr[8..10].copy_from_slice(&16u16.to_le_bytes());
        ram.as_mut_slice()[0x4000..0x400c].copy_from_slice(&hdr);
        ram.as_mut_slice()[0x400c..0x400c + raw_frame.len()].copy_from_slice(&raw_frame);
        write_desc(&mut ram, 0x1000, 0, 0x4000, (12 + raw_frame.len()) as u32, 0, 0);
        ram.as_mut_slice()[0x2002..0x2004].copy_from_slice(&1u16.to_le_bytes());
        ram.as_mut_slice()[0x2004..0x2006].copy_from_slice(&0u16.to_le_bytes());
        legacy.write(REG_QUEUE_NOTIFY, 1, 10, 0, &mut ram).unwrap();
        assert_eq!(legacy.take_tx_frames()[0].1, raw_frame);

        // 2. Rejecting HOST_TSO4 without CSUM (and unoffered features) clears FEATURES_OK
        //    and keeps all fast-path features disabled.
        let mut dev = VirtioNet::with_fast_path([0x02, 0x52, 0x57, 0x00, 0x00, 0x02], true);
        dev.write(REG_DRIVER_FEATURES_SEL, 0, 0, 0, &mut ram).unwrap();
        dev.write(
            REG_DRIVER_FEATURES,
            u64::from(VIRTIO_NET_F_MAC | VIRTIO_NET_F_HOST_TSO4 | VIRTIO_RING_F_EVENT_IDX),
            0,
            0,
            &mut ram,
        )
        .unwrap();
        dev.write(REG_DRIVER_FEATURES_SEL, 1, 0, 0, &mut ram).unwrap();
        dev.write(REG_DRIVER_FEATURES, u64::from(VIRTIO_F_VERSION_1_HIGH), 0, 0, &mut ram)
            .unwrap();
        dev.write(REG_STATUS, u64::from(STATUS_FEATURES_OK), 0, 0, &mut ram)
            .unwrap();
        assert_eq!(dev.read(REG_STATUS, 4) as u32 & STATUS_FEATURES_OK, 0);
        assert!(!dev.event_idx_enabled());
        assert!(!dev.host_tso4_enabled());

        // 3. Fast-path without MRG_RXBUF: num_buffers=1 on RX, and malformed later chain
        //    after an undersized descriptor rolls back with zero cursor/used mutation.
        dev.write(REG_DRIVER_FEATURES_SEL, 0, 0, 0, &mut ram).unwrap();
        dev.write(
            REG_DRIVER_FEATURES,
            u64::from(VIRTIO_NET_F_MAC | VIRTIO_RING_F_EVENT_IDX),
            0,
            0,
            &mut ram,
        )
        .unwrap();
        dev.write(
            REG_STATUS,
            u64::from(STATUS_FEATURES_OK | STATUS_DRIVER_OK),
            0,
            0,
            &mut ram,
        )
        .unwrap();
        assert_ne!(dev.read(REG_STATUS, 4) as u32 & STATUS_FEATURES_OK, 0);
        dev.write(REG_QUEUE_SEL, 0, 0, 0, &mut ram).unwrap();
        dev.write(REG_QUEUE_NUM, 8, 0, 0, &mut ram).unwrap();
        dev.write(REG_QUEUE_DESC_LOW, 0x5000, 0, 0, &mut ram).unwrap();
        dev.write(REG_QUEUE_DRIVER_LOW, 0x6000, 0, 0, &mut ram).unwrap();
        dev.write(REG_QUEUE_DEVICE_LOW, 0x7000, 0, 0, &mut ram).unwrap();
        dev.write(REG_QUEUE_READY, 1, 0, 0, &mut ram).unwrap();

        // Descriptor 0: undersized 16B buffer; Descriptor 1: cyclic (0 -> 1 -> 1).
        write_desc(&mut ram, 0x5000, 0, 0x8000, 16, VRING_DESC_F_WRITE, 0);
        write_desc(
            &mut ram,
            0x5000,
            1,
            0x9000,
            2048,
            VRING_DESC_F_WRITE | VRING_DESC_F_NEXT,
            1,
        );
        ram.as_mut_slice()[0x6002..0x6004].copy_from_slice(&2u16.to_le_bytes());
        ram.as_mut_slice()[0x6004..0x6006].copy_from_slice(&0u16.to_le_bytes());
        ram.as_mut_slice()[0x6006..0x6008].copy_from_slice(&1u16.to_le_bytes());
        assert!(dev.push_rx_frame(&[0xaa; 60], 0, &mut ram).is_err());
        assert_eq!(dev.snapshot().queues[0].next_avail, 0);
        assert_eq!(dev.snapshot().queues[0].next_used, 0);

        // Fix descriptor 1 and verify delivery sets num_buffers = 1.
        write_desc(&mut ram, 0x5000, 1, 0x9000, 2048, VRING_DESC_F_WRITE, 0);
        let (delivered, _) = dev.push_rx_frame(&[0xaa; 60], 0, &mut ram).unwrap();
        assert!(delivered);
        assert_eq!(
            u16::from_le_bytes([ram.as_slice()[0x900a], ram.as_slice()[0x900b]]),
            1
        );

        // 4. Snapshot validation catches bad features against legacy manifest and bad cursors.
        let snap = dev.snapshot();
        snap.validate().unwrap();
        snap.validate_features(true).unwrap();
        assert!(snap.validate_features(false).is_err());

        let mut bad_cursor = snap.clone();
        bad_cursor.queues[0].next_used = bad_cursor.queues[0].next_avail.wrapping_add(1);
        assert!(bad_cursor.validate().is_err());
    }
}
