//! VirtIO-MMIO v2 `virtio-blk` device.
//!
//! Replaces the custom paravirtual `falsim-blk` (`/dev/rwd0`) driver with a
//! standard VirtIO-MMIO v2 block device (`DEVICE_ID = 2`). Linux's mainline
//! `virtio_blk` driver binds directly (`/dev/vda`) across x86_64 KVM, ARM64
//! KVM, and macOS HVF, while every sector read, volatile write, and flush
//! executes against the crash-consistent [`crate::disk::VirtualDisk`].

use std::sync::{Arc, Mutex};

use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};

use crate::disk::{SECTOR_SIZE, VirtualDisk};
use crate::memory::Mapping;
use crate::virtio_mmio::{
    INT_CONFIG, INT_VRING, REG_CONFIG_BASE, REG_CONFIG_GENERATION, REG_DEVICE_FEATURES,
    REG_DEVICE_FEATURES_SEL, REG_DEVICE_ID, REG_DRIVER_FEATURES, REG_DRIVER_FEATURES_SEL,
    REG_INTERRUPT_ACK, REG_INTERRUPT_STATUS, REG_MAGIC, REG_QUEUE_DESC_HIGH, REG_QUEUE_DESC_LOW,
    REG_QUEUE_DEVICE_HIGH, REG_QUEUE_DEVICE_LOW, REG_QUEUE_DRIVER_HIGH, REG_QUEUE_DRIVER_LOW,
    REG_QUEUE_NOTIFY, REG_QUEUE_NUM, REG_QUEUE_NUM_MAX, REG_QUEUE_READY, REG_QUEUE_SEL,
    REG_SHM_LEN_HIGH, REG_SHM_LEN_LOW, REG_STATUS, REG_VENDOR_ID, REG_VERSION, STATUS_DRIVER_OK,
    STATUS_FEATURES_OK, VIRTIO_F_VERSION_1, VIRTIO_F_VERSION_1_HIGH, VIRTIO_MMIO_MAGIC,
    VIRTIO_MMIO_VERSION, VIRTIO_RING_F_EVENT_IDX, VIRTIO_RING_F_INDIRECT_DESC, VIRTIO_VENDOR_ID,
    VringState, check_avail_pending, negotiate_status, preflight_event_idx, preflight_push_used_at,
    push_used, read_avail_head, read_chain_readable, read_used_event, readable_capacity,
    restore_queues, set_high, set_low, validate_sync_vring, vring_need_event,
    walk_chain_with_indirect, writable_capacity, write_avail_event, write_chain_exact,
};

const VIRTIO_ID_BLOCK: u32 = 2;

/// Feature bits (VirtIO 1.2 section 5.2.3).
const VIRTIO_BLK_F_SIZE_MAX: u32 = 1 << 1;
const VIRTIO_BLK_F_SEG_MAX: u32 = 1 << 2;
const VIRTIO_BLK_F_RO: u32 = 1 << 5;
const VIRTIO_BLK_F_BLK_SIZE: u32 = 1 << 6;
const VIRTIO_BLK_F_FLUSH: u32 = 1 << 9;

const OFFERED_FEATURES_LOW: u32 =
    VIRTIO_BLK_F_SIZE_MAX | VIRTIO_BLK_F_SEG_MAX | VIRTIO_BLK_F_BLK_SIZE | VIRTIO_BLK_F_FLUSH;
const OFFERED_FAST_FEATURES_LOW: u32 =
    OFFERED_FEATURES_LOW | VIRTIO_RING_F_INDIRECT_DESC | VIRTIO_RING_F_EVENT_IDX;
const OFFERED_RO_FEATURES_LOW: u32 =
    VIRTIO_BLK_F_SIZE_MAX | VIRTIO_BLK_F_SEG_MAX | VIRTIO_BLK_F_RO | VIRTIO_BLK_F_BLK_SIZE;
const OFFERED_RO_FAST_FEATURES_LOW: u32 =
    OFFERED_RO_FEATURES_LOW | VIRTIO_RING_F_INDIRECT_DESC | VIRTIO_RING_F_EVENT_IDX;

fn offered_features_for_mode(fast_path: bool, read_only: bool) -> u64 {
    let low = match (fast_path, read_only) {
        (false, false) => OFFERED_FEATURES_LOW,
        (true, false) => OFFERED_FAST_FEATURES_LOW,
        (false, true) => OFFERED_RO_FEATURES_LOW,
        (true, true) => OFFERED_RO_FAST_FEATURES_LOW,
    };
    VIRTIO_F_VERSION_1 | u64::from(low)
}

/// Request types (VirtIO 1.2 section 5.2.6).
const VIRTIO_BLK_T_IN: u32 = 0;
const VIRTIO_BLK_T_OUT: u32 = 1;
const VIRTIO_BLK_T_FLUSH: u32 = 4;
const VIRTIO_BLK_T_GET_ID: u32 = 8;

/// Request status codes.
const VIRTIO_BLK_S_OK: u8 = 0;
const VIRTIO_BLK_S_IOERR: u8 = 1;
const VIRTIO_BLK_S_UNSUPP: u8 = 2;

const VIRTIO_BLK_HDR_LEN: usize = 16;
const VIRTIO_BLK_ID_BYTES: usize = 20;
const QUEUE_NUM_MAX: u32 = 128;

/// Maximum segment size advertised in config space (64 KiB).
/// Together with `BLK_SEG_MAX = 64`, every spec-compliant request fits within
/// `MAX_BLK_IO_BYTES` (4 MiB) and `QUEUE_NUM_MAX` (128).
const BLK_SIZE_MAX: u32 = 64 << 10;
/// Maximum data segments per request advertised in config space.
const BLK_SEG_MAX: u32 = 64;
/// Maximum total payload length accepted for a single block request (4 MiB).
const MAX_BLK_IO_BYTES: usize = (BLK_SIZE_MAX as usize) * (BLK_SEG_MAX as usize);

/// The writable disk's serial number. It keeps the project's old name, which
/// recorded guests have read.
const DEVICE_SERIAL: &[u8; VIRTIO_BLK_ID_BYTES] = b"falsum-vda\0\0\0\0\0\0\0\0\0\0";
/// The read-only root block device's serial number, exposed at
/// `/sys/block/vd*/serial` so `falsim-init` never confuses it with `/data`.
pub const ROOT_DEVICE_SERIAL_STR: &str = "falsim-root";
const ROOT_DEVICE_SERIAL: &[u8; VIRTIO_BLK_ID_BYTES] = b"falsim-root\0\0\0\0\0\0\0\0\0";

enum BlkBackend<'a> {
    Writable(Option<&'a Arc<Mutex<VirtualDisk>>>),
    ReadOnly(&'a dyn crate::ro_block::ReadOnlyBlock),
}

/// Outcome of a `VirtioBlk` MMIO write.
#[derive(Debug, Default)]
pub struct BlkWriteOutcome {
    pub irq_level: bool,
    pub dirty_pages: Vec<usize>,
    /// Virtual-time I/O latency delay sampled from [`VirtualDisk`] faults.
    pub delay_ns: u64,
    /// Number of block requests completed during this operation.
    pub completed: usize,
}

/// Serializable snapshot of [`VirtioBlk`] transport state (disk bytes and
/// volatile write-cache sectors are captured separately in [`crate::disk::DiskSnapshot`]).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VirtioBlkSnapshot {
    pub capacity_sectors: u64,
    pub status: u32,
    pub device_features_sel: u32,
    pub driver_features_sel: u32,
    pub driver_features: u64,
    pub queue_sel: u32,
    pub interrupt_status: u32,
    pub queues: Vec<VringState>,
    /// Whether `FaultKind::StallDisk` is holding completions on this device.
    /// Skipped from the v10..v14 bincode body and carried in the v15
    /// `ClusterDiskFaultExtension` trailer so historical snapshots stay
    /// byte-for-byte decodable.
    #[serde(skip)]
    pub stalled: bool,
}

impl VirtioBlkSnapshot {
    /// Validates structural invariants shared by restore and `falsim gc`.
    pub fn validate(&self) -> Result<()> {
        if self.queues.len() != 1 {
            bail!(
                "virtio-blk snapshot contains {} queues (expected 1)",
                self.queues.len()
            );
        }
        if (self.interrupt_status & !(INT_VRING | INT_CONFIG)) != 0 {
            bail!(
                "virtio-blk snapshot has invalid interrupt_status {:#x}",
                self.interrupt_status
            );
        }
        validate_sync_vring("virtio-blk", 0, &self.queues[0], QUEUE_NUM_MAX)?;
        Ok(())
    }

    /// Validates that accepted `driver_features` are permitted under
    /// `fast_path` (shared across restore and `falsim gc`). Snapshots taken
    /// before `STATUS_FEATURES_OK` is set are allowed to carry in-progress
    /// feature writes.
    pub fn validate_features(&self, fast_path: bool) -> Result<()> {
        self.validate_features_for(fast_path, false)
    }

    /// Validates accepted `driver_features` for either a writable or read-only
    /// `virtio-blk` device.
    pub fn validate_features_for(&self, fast_path: bool, read_only: bool) -> Result<()> {
        if (self.status & STATUS_FEATURES_OK) != 0 {
            let offered = offered_features_for_mode(fast_path, read_only);
            if (self.driver_features & VIRTIO_F_VERSION_1) == 0
                || (self.driver_features & !offered) != 0
            {
                bail!(
                    "virtio-blk snapshot has invalid accepted driver_features {:#x} \
                     for fast_path={fast_path} read_only={read_only} (offered {offered:#x})",
                    self.driver_features
                );
            }
        }
        Ok(())
    }
}

/// VirtIO-MMIO v2 `virtio-blk` device (queue 0 = requestq).
#[derive(Clone, Debug)]
pub struct VirtioBlk {
    capacity_sectors: u64,
    fast_path: bool,
    read_only: bool,
    status: u32,
    device_features_sel: u32,
    driver_features_sel: u32,
    driver_features: u64,
    queue_sel: u32,
    interrupt_status: u32,
    queues: [VringState; 1],
    /// When true (`FaultKind::StallDisk`), queued avail-ring requests are held
    /// without completing until unstalled.
    stalled: bool,
}

impl VirtioBlk {
    pub fn new(capacity_bytes: u64) -> Self {
        Self::with_fast_path(capacity_bytes, false)
    }

    pub fn with_fast_path(capacity_bytes: u64, fast_path: bool) -> Self {
        Self {
            capacity_sectors: capacity_bytes / SECTOR_SIZE as u64,
            fast_path,
            read_only: false,
            status: 0,
            device_features_sel: 0,
            driver_features_sel: 0,
            driver_features: 0,
            queue_sel: 0,
            interrupt_status: 0,
            queues: [VringState::default()],
            stalled: false,
        }
    }

    /// Constructs a read-only `virtio-blk` device (`VIRTIO_BLK_F_RO`, serial
    /// `"falsim-root"`) used for block-backed or `nbd+unix://` root filesystems.
    pub fn new_read_only(capacity_bytes: u64, fast_path: bool) -> Self {
        Self {
            capacity_sectors: capacity_bytes / SECTOR_SIZE as u64,
            fast_path,
            read_only: true,
            status: 0,
            device_features_sel: 0,
            driver_features_sel: 0,
            driver_features: 0,
            queue_sel: 0,
            interrupt_status: 0,
            queues: [VringState::default()],
            stalled: false,
        }
    }

    fn offered_features_low(&self) -> u32 {
        offered_features_for_mode(self.fast_path, self.read_only) as u32
    }

    fn offered_features(&self) -> u64 {
        offered_features_for_mode(self.fast_path, self.read_only)
    }

    fn accepted_features(&self) -> u64 {
        if (self.status & STATUS_FEATURES_OK) != 0
            && (self.driver_features & VIRTIO_F_VERSION_1) != 0
            && (self.driver_features & !self.offered_features()) == 0
        {
            self.driver_features
        } else {
            0
        }
    }

    fn event_idx_enabled(&self) -> bool {
        (self.accepted_features() & u64::from(VIRTIO_RING_F_EVENT_IDX)) != 0
    }

    fn indirect_desc_enabled(&self) -> bool {
        (self.accepted_features() & u64::from(VIRTIO_RING_F_INDIRECT_DESC)) != 0
    }

    /// Updates the advertised capacity in 512-byte sectors when an externally
    /// opened [`VirtualDisk`] is attached after boot setup.
    pub fn set_capacity_bytes(&mut self, capacity_bytes: u64) {
        self.capacity_sectors = capacity_bytes / SECTOR_SIZE as u64;
    }

    pub fn snapshot(&self) -> VirtioBlkSnapshot {
        VirtioBlkSnapshot {
            capacity_sectors: self.capacity_sectors,
            status: self.status,
            device_features_sel: self.device_features_sel,
            driver_features_sel: self.driver_features_sel,
            driver_features: self.driver_features,
            queue_sel: self.queue_sel,
            interrupt_status: self.interrupt_status,
            queues: self.queues.to_vec(),
            stalled: self.stalled,
        }
    }

    pub fn restore(&mut self, snap: &VirtioBlkSnapshot) {
        self.capacity_sectors = snap.capacity_sectors;
        self.status = snap.status;
        self.device_features_sel = snap.device_features_sel;
        self.driver_features_sel = snap.driver_features_sel;
        self.driver_features = snap.driver_features;
        self.queue_sel = snap.queue_sel;
        self.interrupt_status = snap.interrupt_status;
        restore_queues(&mut self.queues, &snap.queues);
        self.stalled = snap.stalled;
    }

    /// Returns true if host-controlled `FaultKind::StallDisk` is holding
    /// completions on this block device.
    pub fn is_stalled(&self) -> bool {
        self.stalled
    }

    /// Directly updates the `stalled` flag without draining queued requests
    /// (used to roll back on post-drain notification errors or clear a stall on
    /// an already-exited VM without advancing its clock).
    pub fn force_stalled_flag(&mut self, stalled: bool) {
        self.stalled = stalled;
    }

    /// Inspects pending VirtIO interrupt status bits without clearing them.
    pub fn peek_interrupt_status(&self) -> u32 {
        self.interrupt_status
    }

    /// Clears the specified VirtIO interrupt status bits after delivery commits.
    pub fn clear_interrupt_status(&mut self, bits: u32) {
        self.interrupt_status &= !bits;
    }

    /// Enables or clears a deterministic disk stall (`FaultKind::StallDisk`).
    /// When clearing a stall (`stalled == false`), drains any avail-ring
    /// requests that queued while stalled and raises `INT_VRING` so blocked
    /// guest I/O threads wake up deterministically.
    ///
    /// On a mid-batch host I/O error during unstall, restores the prior
    /// `stalled` flag and returns `Err((partial_outcome, err))` so the caller
    /// still records `dirty_pages`, `delay_ns`, and any `INT_VRING` raised for
    /// the committed prefix before propagating `err`.
    pub fn set_stalled(
        &mut self,
        stalled: bool,
        disk: Option<&Arc<Mutex<VirtualDisk>>>,
        ram_base: u64,
        ram: &mut Mapping,
    ) -> std::result::Result<BlkWriteOutcome, (BlkWriteOutcome, anyhow::Error)> {
        let mut outcome = BlkWriteOutcome {
            irq_level: self.irq_pending(),
            dirty_pages: Vec::new(),
            delay_ns: 0,
            completed: 0,
        };
        if stalled {
            self.stalled = true;
            return Ok(outcome);
        }
        let prev = self.stalled;
        self.stalled = false;
        let res = self.process_requests(
            false,
            BlkBackend::Writable(disk),
            ram_base,
            ram,
            &mut outcome.dirty_pages,
            &mut outcome.delay_ns,
            &mut outcome.completed,
        );
        outcome.irq_level = self.irq_pending();
        match res {
            Ok(()) => Ok(outcome),
            Err(err) => {
                self.stalled = prev;
                Err((outcome, err))
            }
        }
    }

    pub fn irq_pending(&self) -> bool {
        self.interrupt_status != 0
    }

    /// Takes and clears `interrupt_status` for fast shared-page VirtIO IRQ delivery.
    pub fn take_interrupt_status(&mut self) -> u32 {
        std::mem::replace(&mut self.interrupt_status, 0)
    }

    /// Resets volatile device state while preserving configured capacity.
    pub fn reset(&mut self) {
        self.status = 0;
        self.device_features_sel = 0;
        self.driver_features_sel = 0;
        self.driver_features = 0;
        self.queue_sel = 0;
        self.interrupt_status = 0;
        self.queues[0].reset();
    }

    /// Reads 1, 2, 4, or 8 bytes from the VirtIO-MMIO register page.
    pub fn read_mmio(&self, offset: u16, size: usize) -> u64 {
        if offset >= REG_CONFIG_BASE {
            return self.read_config(usize::from(offset - REG_CONFIG_BASE), size);
        }
        let val = match offset {
            REG_MAGIC => VIRTIO_MMIO_MAGIC,
            REG_VERSION => VIRTIO_MMIO_VERSION,
            REG_DEVICE_ID => VIRTIO_ID_BLOCK,
            REG_VENDOR_ID => VIRTIO_VENDOR_ID,
            REG_DEVICE_FEATURES => match self.device_features_sel {
                0 => self.offered_features_low(),
                1 => VIRTIO_F_VERSION_1_HIGH,
                _ => 0,
            },
            REG_QUEUE_NUM_MAX => {
                if self.queue_sel == 0 {
                    QUEUE_NUM_MAX
                } else {
                    0
                }
            }
            REG_QUEUE_READY => self.current_queue().map_or(0, |q| u32::from(q.ready)),
            REG_INTERRUPT_STATUS => self.interrupt_status,
            REG_STATUS => self.status,
            REG_SHM_LEN_LOW | REG_SHM_LEN_HIGH => u32::MAX,
            REG_CONFIG_GENERATION => 0,
            _ => 0,
        };
        u64::from(val)
    }

    /// Handles a write to the VirtIO-MMIO register page, executing any queued
    /// block requests synchronously against `disk`.
    pub fn write_mmio(
        &mut self,
        offset: u16,
        value: u32,
        disk: Option<&Arc<Mutex<VirtualDisk>>>,
        ram_base: u64,
        ram: &mut Mapping,
    ) -> Result<BlkWriteOutcome> {
        self.write_mmio_inner(offset, value, BlkBackend::Writable(disk), ram_base, ram)
    }

    /// Handles a write to the VirtIO-MMIO register page for a read-only root
    /// block device, serving reads synchronously from `backing` with zero
    /// virtual-time latency and rejecting all write/flush requests.
    pub fn write_mmio_ro(
        &mut self,
        offset: u16,
        value: u32,
        backing: &dyn crate::ro_block::ReadOnlyBlock,
        ram_base: u64,
        ram: &mut Mapping,
    ) -> Result<BlkWriteOutcome> {
        self.write_mmio_inner(offset, value, BlkBackend::ReadOnly(backing), ram_base, ram)
    }

    fn write_mmio_inner(
        &mut self,
        offset: u16,
        value: u32,
        backend: BlkBackend<'_>,
        ram_base: u64,
        ram: &mut Mapping,
    ) -> Result<BlkWriteOutcome> {
        let mut outcome = BlkWriteOutcome {
            irq_level: self.irq_pending(),
            dirty_pages: Vec::new(),
            delay_ns: 0,
            completed: 0,
        };
        match offset {
            REG_DEVICE_FEATURES_SEL => self.device_features_sel = value,
            REG_DRIVER_FEATURES_SEL => self.driver_features_sel = value,
            REG_DRIVER_FEATURES => match self.driver_features_sel {
                0 => {
                    self.driver_features =
                        (self.driver_features & !0xffff_ffff) | u64::from(value);
                }
                1 => {
                    self.driver_features =
                        (self.driver_features & 0xffff_ffff) | (u64::from(value) << 32);
                }
                _ => {}
            },
            REG_QUEUE_SEL => self.queue_sel = value,
            REG_QUEUE_NUM => {
                if let Some(q) = self.current_queue_mut() {
                    q.num = value.min(QUEUE_NUM_MAX);
                }
            }
            REG_QUEUE_READY => {
                if let Some(q) = self.current_queue_mut() {
                    q.ready = value != 0;
                }
            }
            REG_QUEUE_NOTIFY => {
                if value == 0 {
                    self.process_requests(
                        false,
                        backend,
                        ram_base,
                        ram,
                        &mut outcome.dirty_pages,
                        &mut outcome.delay_ns,
                        &mut outcome.completed,
                    )?;
                }
            }
            REG_INTERRUPT_ACK => {
                self.interrupt_status &= !value;
            }
            REG_STATUS => {
                if value == 0 {
                    self.reset();
                } else {
                    self.status =
                        negotiate_status(value, self.driver_features, self.offered_features());
                }
            }
            REG_QUEUE_DESC_LOW => set_low(&mut self.queues, self.queue_sel, |q| &mut q.desc_addr, value),
            REG_QUEUE_DESC_HIGH => set_high(&mut self.queues, self.queue_sel, |q| &mut q.desc_addr, value),
            REG_QUEUE_DRIVER_LOW => set_low(&mut self.queues, self.queue_sel, |q| &mut q.driver_addr, value),
            REG_QUEUE_DRIVER_HIGH => set_high(&mut self.queues, self.queue_sel, |q| &mut q.driver_addr, value),
            REG_QUEUE_DEVICE_LOW => set_low(&mut self.queues, self.queue_sel, |q| &mut q.device_addr, value),
            REG_QUEUE_DEVICE_HIGH => set_high(&mut self.queues, self.queue_sel, |q| &mut q.device_addr, value),
            _ => {}
        }
        outcome.irq_level = self.irq_pending();
        Ok(outcome)
    }

    /// Processes a fast-path queue notification (`PORT_VIRTIO_NOTIFY`),
    /// optionally suppressing `INT_VRING` when the guest will poll and complete
    /// the used ring synchronously right after the notify returns.
    pub fn notify_queue(
        &mut self,
        queue_idx: u32,
        suppress_vring_irq: bool,
        disk: Option<&Arc<Mutex<VirtualDisk>>>,
        ram_base: u64,
        ram: &mut Mapping,
    ) -> Result<BlkWriteOutcome> {
        self.notify_queue_inner(
            queue_idx,
            suppress_vring_irq,
            BlkBackend::Writable(disk),
            ram_base,
            ram,
        )
    }

    /// Processes a fast-path queue notification (`PORT_VIRTIO_NOTIFY`) for a
    /// read-only root block device.
    pub fn notify_queue_ro(
        &mut self,
        queue_idx: u32,
        suppress_vring_irq: bool,
        ro: &dyn crate::ro_block::ReadOnlyBlock,
        ram_base: u64,
        ram: &mut Mapping,
    ) -> Result<BlkWriteOutcome> {
        self.notify_queue_inner(
            queue_idx,
            suppress_vring_irq,
            BlkBackend::ReadOnly(ro),
            ram_base,
            ram,
        )
    }

    fn notify_queue_inner(
        &mut self,
        queue_idx: u32,
        suppress_vring_irq: bool,
        backend: BlkBackend<'_>,
        ram_base: u64,
        ram: &mut Mapping,
    ) -> Result<BlkWriteOutcome> {
        let mut outcome = BlkWriteOutcome {
            irq_level: self.irq_pending(),
            dirty_pages: Vec::new(),
            delay_ns: 0,
            completed: 0,
        };
        if queue_idx == 0 {
            self.process_requests(
                suppress_vring_irq,
                backend,
                ram_base,
                ram,
                &mut outcome.dirty_pages,
                &mut outcome.delay_ns,
                &mut outcome.completed,
            )?;
        }
        outcome.irq_level = self.irq_pending();
        Ok(outcome)
    }

    fn current_queue(&self) -> Option<&VringState> {
        self.queues.get(self.queue_sel as usize)
    }

    fn current_queue_mut(&mut self) -> Option<&mut VringState> {
        self.queues.get_mut(self.queue_sel as usize)
    }

    fn read_config(&self, off: usize, size: usize) -> u64 {
        let mut cfg = [0u8; 24];
        cfg[0..8].copy_from_slice(&self.capacity_sectors.to_le_bytes());
        cfg[8..12].copy_from_slice(&BLK_SIZE_MAX.to_le_bytes());
        cfg[12..16].copy_from_slice(&BLK_SEG_MAX.to_le_bytes());
        // bytes 16..20: geometry (zero)
        cfg[20..24].copy_from_slice(&(SECTOR_SIZE as u32).to_le_bytes());

        let mut out = 0u64;
        for i in 0..size.min(8) {
            let b = cfg.get(off + i).copied().unwrap_or(0);
            out |= u64::from(b) << (i * 8);
        }
        out
    }

    /// Writes `status` at the final writable byte while zero-initializing any
    /// preceding writable data bytes so `used.len = w_cap` never exposes
    /// uninitialized bytes (VirtIO 1.2 section 2.7.8.2-3).
    fn write_status_only(
        chain: &[crate::virtio_mmio::Desc],
        w_cap: usize,
        status: u8,
        ram_base: u64,
        ram: &mut Mapping,
        dirty_pages: &mut Vec<usize>,
    ) -> Result<u32> {
        if w_cap == 0 {
            return Ok(0);
        }
        let mut buf = vec![0u8; w_cap];
        buf[w_cap - 1] = status;
        let wrote = write_chain_exact(chain, &buf, ram_base, ram, dirty_pages)?;
        debug_assert!(wrote);
        Ok(w_cap as u32)
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "virtqueue drain needs device, backend, RAM, dirty-page, delay, and completion outputs"
    )]
    fn process_requests(
        &mut self,
        suppress_vring_irq: bool,
        backend: BlkBackend<'_>,
        ram_base: u64,
        ram: &mut Mapping,
        dirty_pages: &mut Vec<usize>,
        delay_ns: &mut u64,
        completed: &mut usize,
    ) -> Result<()> {
        if self.stalled
            || (self.status & STATUS_DRIVER_OK) == 0
            || !self.queues[0].is_valid(QUEUE_NUM_MAX)
        {
            return Ok(());
        }
        let pending = check_avail_pending(&self.queues[0], QUEUE_NUM_MAX, ram_base, ram)?;
        let use_event_idx = self.event_idx_enabled();
        let allow_indirect = self.indirect_desc_enabled();
        if use_event_idx {
            preflight_event_idx(&self.queues[0], QUEUE_NUM_MAX, ram_base, ram)?;
        }
        if pending == 0 {
            if use_event_idx {
                write_avail_event(
                    &self.queues[0],
                    QUEUE_NUM_MAX,
                    self.queues[0].next_avail,
                    ram_base,
                    ram,
                    dirty_pages,
                )?;
            }
            return Ok(());
        }

        // Stage phase: validate every descriptor chain, GPA range, and used-ring
        // target before mutating VirtualDisk, guest RAM, or queue cursors.
        struct StagedReq {
            head: u16,
            chain: Vec<crate::virtio_mmio::Desc>,
            readable: Option<Vec<u8>>,
            w_cap: usize,
        }
        let mut staged = Vec::with_capacity(usize::from(pending));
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
            let r_cap = readable_capacity(&chain, ram_base, ram)?;
            let w_cap = writable_capacity(&chain, ram_base, ram)?;
            preflight_push_used_at(&self.queues[0], QUEUE_NUM_MAX, i, ram_base, ram)?;
            let readable = if r_cap <= VIRTIO_BLK_HDR_LEN + MAX_BLK_IO_BYTES {
                Some(read_chain_readable(
                    &chain,
                    VIRTIO_BLK_HDR_LEN + MAX_BLK_IO_BYTES,
                    ram_base,
                    ram,
                )?)
            } else {
                None
            };
            staged.push(StagedReq {
                head,
                chain,
                readable,
                w_cap,
            });
        }

        // Commit phase: all rings and GPAs are validated; execute and complete.
        // If a later request hits a host backing I/O error after earlier
        // requests have already published used entries, still update
        // `avail_event` and `INT_VRING` for the committed prefix before
        // returning the error so retries never lose earlier completion IRQs.
        let old_used = self.queues[0].next_used;
        for req in staged {
            let used_res = match req.readable {
                Some(ref readable) if readable.len() >= VIRTIO_BLK_HDR_LEN && req.w_cap > 0 => {
                    let req_type =
                        u32::from_le_bytes([readable[0], readable[1], readable[2], readable[3]]);
                    let sector = u64::from_le_bytes([
                        readable[8],
                        readable[9],
                        readable[10],
                        readable[11],
                        readable[12],
                        readable[13],
                        readable[14],
                        readable[15],
                    ]);
                    self.execute_request(
                        req_type,
                        sector,
                        &readable[VIRTIO_BLK_HDR_LEN..],
                        &req.chain,
                        req.w_cap,
                        &backend,
                        ram_base,
                        ram,
                        dirty_pages,
                        delay_ns,
                    )
                }
                _ => Self::write_status_only(
                    &req.chain,
                    req.w_cap,
                    VIRTIO_BLK_S_IOERR,
                    ram_base,
                    ram,
                    dirty_pages,
                ),
            };

            let used_len = match used_res {
                Ok(len) => len,
                Err(e) => {
                    if self.queues[0].next_used != old_used {
                        let _ = self.finish_blk_notifications(
                            use_event_idx,
                            suppress_vring_irq,
                            old_used,
                            ram_base,
                            ram,
                            dirty_pages,
                        );
                    }
                    return Err(e);
                }
            };

            self.queues[0].next_avail = self.queues[0].next_avail.wrapping_add(1);
            push_used(
                &mut self.queues[0],
                QUEUE_NUM_MAX,
                req.head,
                used_len,
                ram_base,
                ram,
                dirty_pages,
            )?;
            *completed += 1;
        }

        self.finish_blk_notifications(
            use_event_idx,
            suppress_vring_irq,
            old_used,
            ram_base,
            ram,
            dirty_pages,
        )
    }

    fn finish_blk_notifications(
        &mut self,
        use_event_idx: bool,
        suppress_vring_irq: bool,
        old_used: u16,
        ram_base: u64,
        ram: &mut Mapping,
        dirty_pages: &mut Vec<usize>,
    ) -> Result<()> {
        let should_irq = if use_event_idx {
            write_avail_event(
                &self.queues[0],
                QUEUE_NUM_MAX,
                self.queues[0].next_avail,
                ram_base,
                ram,
                dirty_pages,
            )?;
            if suppress_vring_irq {
                false
            } else {
                let used_event = read_used_event(&self.queues[0], QUEUE_NUM_MAX, ram_base, ram)?;
                vring_need_event(used_event, self.queues[0].next_used, old_used)
            }
        } else {
            !suppress_vring_irq
        };
        if should_irq {
            self.interrupt_status |= INT_VRING;
        }
        Ok(())
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "block request dispatch takes parsed request fields alongside device and RAM references"
    )]
    fn execute_request(
        &self,
        req_type: u32,
        sector: u64,
        write_payload: &[u8],
        chain: &[crate::virtio_mmio::Desc],
        w_cap: usize,
        backend: &BlkBackend<'_>,
        ram_base: u64,
        ram: &mut Mapping,
        dirty_pages: &mut Vec<usize>,
        delay_ns: &mut u64,
    ) -> Result<u32> {
        let status_off = w_cap - 1;
        if req_type == VIRTIO_BLK_T_GET_ID {
            let mut buf = vec![0u8; w_cap];
            let id_len = status_off.min(VIRTIO_BLK_ID_BYTES);
            let serial = if self.read_only {
                ROOT_DEVICE_SERIAL
            } else {
                DEVICE_SERIAL
            };
            buf[..id_len].copy_from_slice(&serial[..id_len]);
            buf[status_off] = VIRTIO_BLK_S_OK;
            let wrote = write_chain_exact(chain, &buf, ram_base, ram, dirty_pages)?;
            debug_assert!(wrote);
            return Ok(w_cap as u32);
        }

        if let BlkBackend::ReadOnly(ro) = backend {
            return match req_type {
                VIRTIO_BLK_T_IN => {
                    let data_len = status_off;
                    let byte_off = sector.checked_mul(SECTOR_SIZE as u64);
                    let in_bounds = byte_off.is_some_and(|off| {
                        off.checked_add(data_len as u64)
                            .is_some_and(|end| end <= ro.len())
                    });
                    if data_len == 0
                        || data_len > MAX_BLK_IO_BYTES
                        || !data_len.is_multiple_of(SECTOR_SIZE)
                        || !in_bounds
                    {
                        return Self::write_status_only(
                            chain,
                            w_cap,
                            VIRTIO_BLK_S_IOERR,
                            ram_base,
                            ram,
                            dirty_pages,
                        );
                    }
                    let mut buf = vec![0u8; data_len + 1];
                    ro.read_exact_at(byte_off.expect("checked"), &mut buf[..data_len])?;
                    buf[data_len] = VIRTIO_BLK_S_OK;
                    let wrote = write_chain_exact(chain, &buf, ram_base, ram, dirty_pages)?;
                    debug_assert!(wrote);
                    Ok(w_cap as u32)
                }
                VIRTIO_BLK_T_OUT => Self::write_status_only(
                    chain,
                    w_cap,
                    VIRTIO_BLK_S_IOERR,
                    ram_base,
                    ram,
                    dirty_pages,
                ),
                _ => Self::write_status_only(
                    chain,
                    w_cap,
                    VIRTIO_BLK_S_UNSUPP,
                    ram_base,
                    ram,
                    dirty_pages,
                ),
            };
        }

        if !matches!(req_type, VIRTIO_BLK_T_IN | VIRTIO_BLK_T_OUT | VIRTIO_BLK_T_FLUSH) {
            return Self::write_status_only(
                chain,
                w_cap,
                VIRTIO_BLK_S_UNSUPP,
                ram_base,
                ram,
                dirty_pages,
            );
        }

        let BlkBackend::Writable(disk_opt) = backend else {
            unreachable!();
        };
        let Some(disk_arc) = *disk_opt else {
            return Self::write_status_only(
                chain,
                w_cap,
                VIRTIO_BLK_S_IOERR,
                ram_base,
                ram,
                dirty_pages,
            );
        };

        let mut disk = disk_arc
            .lock()
            .map_err(|_| anyhow::anyhow!("virtual disk lock poisoned"))?;
        let (saved_rng, saved_stats) = disk.fault_rng_and_stats();
        let base_us = match req_type {
            VIRTIO_BLK_T_IN => disk.faults().read_latency_us,
            VIRTIO_BLK_T_OUT => disk.faults().write_latency_us,
            VIRTIO_BLK_T_FLUSH => disk.faults().flush_latency_us,
            _ => 0,
        };
        let req_delay = disk.sample_io_delay_ns(base_us);

        let is_write_or_flush = matches!(req_type, VIRTIO_BLK_T_OUT | VIRTIO_BLK_T_FLUSH);
        if disk.should_fail_io_op(is_write_or_flush) {
            drop(disk);
            let written = Self::write_status_only(
                chain,
                w_cap,
                VIRTIO_BLK_S_IOERR,
                ram_base,
                ram,
                dirty_pages,
            )?;
            *delay_ns = delay_ns.saturating_add(req_delay);
            return Ok(written);
        }

        let res = match req_type {
            VIRTIO_BLK_T_IN => {
                let data_len = status_off;
                if data_len == 0
                    || data_len > MAX_BLK_IO_BYTES
                    || !data_len.is_multiple_of(SECTOR_SIZE)
                {
                    drop(disk);
                    Self::write_status_only(
                        chain,
                        w_cap,
                        VIRTIO_BLK_S_IOERR,
                        ram_base,
                        ram,
                        dirty_pages,
                    )
                } else {
                    let mut buf = vec![0u8; data_len + 1];
                    match disk.read_sectors(sector, &mut buf[..data_len]) {
                        Ok(ok) => {
                            drop(disk);
                            if ok {
                                buf[data_len] = VIRTIO_BLK_S_OK;
                                let wrote =
                                    write_chain_exact(chain, &buf, ram_base, ram, dirty_pages)?;
                                debug_assert!(wrote);
                                Ok(w_cap as u32)
                            } else {
                                Self::write_status_only(
                                    chain,
                                    w_cap,
                                    VIRTIO_BLK_S_IOERR,
                                    ram_base,
                                    ram,
                                    dirty_pages,
                                )
                            }
                        }
                        Err(e) => {
                            disk.restore_fault_rng_and_stats(saved_rng, saved_stats);
                            Err(e)
                        }
                    }
                }
            }
            VIRTIO_BLK_T_OUT => {
                if write_payload.is_empty()
                    || write_payload.len() > MAX_BLK_IO_BYTES
                    || !write_payload.len().is_multiple_of(SECTOR_SIZE)
                {
                    drop(disk);
                    Self::write_status_only(
                        chain,
                        w_cap,
                        VIRTIO_BLK_S_IOERR,
                        ram_base,
                        ram,
                        dirty_pages,
                    )
                } else {
                    // Per VirtIO 1.2 section 5.2.6.2, when FLUSH is offered without
                    // CONFIG_WCE and the driver does not negotiate FLUSH, writes
                    // must be committed durably before reporting completion.
                    let write_through =
                        (self.accepted_features() & u64::from(VIRTIO_BLK_F_FLUSH)) == 0;
                    match disk.write_sectors(sector, write_payload, write_through) {
                        Ok(ok) => {
                            drop(disk);
                            let status = if ok {
                                VIRTIO_BLK_S_OK
                            } else {
                                VIRTIO_BLK_S_IOERR
                            };
                            Self::write_status_only(
                                chain,
                                w_cap,
                                status,
                                ram_base,
                                ram,
                                dirty_pages,
                            )
                        }
                        Err(e) => {
                            disk.restore_fault_rng_and_stats(saved_rng, saved_stats);
                            Err(e)
                        }
                    }
                }
            }
            VIRTIO_BLK_T_FLUSH => match disk.flush() {
                Ok(()) => {
                    drop(disk);
                    Self::write_status_only(
                        chain,
                        w_cap,
                        VIRTIO_BLK_S_OK,
                        ram_base,
                        ram,
                        dirty_pages,
                    )
                }
                Err(e) => {
                    disk.restore_fault_rng_and_stats(saved_rng, saved_stats);
                    Err(e)
                }
            },
            _ => unreachable!(),
        }?;
        *delay_ns = delay_ns.saturating_add(req_delay);
        Ok(res)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::disk::{DiskFaultConfig, DiskOptions};
    use crate::virtio_mmio::{VRING_DESC_F_NEXT, VRING_DESC_F_WRITE};

    fn write_desc(
        ram: &mut Mapping,
        desc_base: u64,
        idx: u16,
        addr: u64,
        len: u32,
        flags: u16,
        next: u16,
    ) {
        let off = desc_base as usize + idx as usize * 16;
        let s = ram.as_mut_slice();
        s[off..off + 8].copy_from_slice(&addr.to_le_bytes());
        s[off + 8..off + 12].copy_from_slice(&len.to_le_bytes());
        s[off + 12..off + 14].copy_from_slice(&flags.to_le_bytes());
        s[off + 14..off + 16].copy_from_slice(&next.to_le_bytes());
    }

    fn push_avail(ram: &mut Mapping, driver_addr: u64, avail_idx: u16, head: u16) {
        let slot = avail_idx % 8;
        let s = ram.as_mut_slice();
        let ring_off = driver_addr as usize + 4 + slot as usize * 2;
        s[ring_off..ring_off + 2].copy_from_slice(&head.to_le_bytes());
        let next_idx = avail_idx.wrapping_add(1);
        s[driver_addr as usize + 2..driver_addr as usize + 4]
            .copy_from_slice(&next_idx.to_le_bytes());
    }

    fn setup_blk(capacity_bytes: u64) -> (VirtioBlk, Mapping) {
        setup_blk_with_features(capacity_bytes, OFFERED_FEATURES_LOW)
    }

    fn setup_blk_with_features(capacity_bytes: u64, features_low: u32) -> (VirtioBlk, Mapping) {
        let mut blk = VirtioBlk::new(capacity_bytes);
        let mut ram = Mapping::anonymous(128 * 1024).unwrap();
        blk.write_mmio(REG_DRIVER_FEATURES_SEL, 0, None, 0, &mut ram)
            .unwrap();
        blk.write_mmio(REG_DRIVER_FEATURES, features_low, None, 0, &mut ram)
            .unwrap();
        blk.write_mmio(REG_DRIVER_FEATURES_SEL, 1, None, 0, &mut ram)
            .unwrap();
        blk.write_mmio(
            REG_DRIVER_FEATURES,
            VIRTIO_F_VERSION_1_HIGH,
            None,
            0,
            &mut ram,
        )
        .unwrap();
        blk.write_mmio(REG_STATUS, STATUS_FEATURES_OK, None, 0, &mut ram)
            .unwrap();
        assert_ne!(blk.read_mmio(REG_STATUS, 4) as u32 & STATUS_FEATURES_OK, 0);
        blk.write_mmio(REG_QUEUE_SEL, 0, None, 0, &mut ram).unwrap();
        blk.write_mmio(REG_QUEUE_NUM, 8, None, 0, &mut ram).unwrap();
        blk.write_mmio(REG_QUEUE_DESC_LOW, 0x1000, None, 0, &mut ram)
            .unwrap();
        blk.write_mmio(REG_QUEUE_DRIVER_LOW, 0x2000, None, 0, &mut ram)
            .unwrap();
        blk.write_mmio(REG_QUEUE_DEVICE_LOW, 0x3000, None, 0, &mut ram)
            .unwrap();
        blk.write_mmio(REG_QUEUE_READY, 1, None, 0, &mut ram)
            .unwrap();
        blk.write_mmio(
            REG_STATUS,
            STATUS_FEATURES_OK | STATUS_DRIVER_OK,
            None,
            0,
            &mut ram,
        )
        .unwrap();
        (blk, ram)
    }

    fn make_disk(capacity_bytes: u64) -> Arc<Mutex<VirtualDisk>> {
        let opts = DiskOptions {
            capacity_bytes,
            spill_dir: Some(std::env::temp_dir()),
            ..Default::default()
        };
        Arc::new(Mutex::new(VirtualDisk::open(opts).unwrap()))
    }

    #[test]
    fn write_flush_read_and_power_loss_semantics() {
        let disk = make_disk(2 * 1024 * 1024);
        let (mut blk, mut ram) = setup_blk(2 * 1024 * 1024);

        // Verify config space capacity (both 4-byte and 8-byte reads) and feature bits.
        let cap_lo = blk.read_mmio(REG_CONFIG_BASE, 4);
        let cap_hi = blk.read_mmio(REG_CONFIG_BASE + 4, 4);
        assert_eq!(cap_lo | (cap_hi << 32), (2 * 1024 * 1024) / 512);
        assert_eq!(blk.read_mmio(REG_CONFIG_BASE, 8), (2 * 1024 * 1024) / 512);
        assert_ne!(
            blk.read_mmio(REG_DEVICE_FEATURES, 4) & u64::from(VIRTIO_BLK_F_FLUSH),
            0
        );

        // Write 2 sectors (1024 bytes) split across two scatter-gather descriptors at sector 4.
        let mut hdr = [0u8; 16];
        hdr[0..4].copy_from_slice(&VIRTIO_BLK_T_OUT.to_le_bytes());
        hdr[8..16].copy_from_slice(&4u64.to_le_bytes());
        ram.as_mut_slice()[0x4000..0x4010].copy_from_slice(&hdr);
        ram.as_mut_slice()[0x5000..0x5200].fill(0xAA);
        ram.as_mut_slice()[0x5200..0x5400].fill(0x55);
        ram.as_mut_slice()[0x6000] = 0xFF;

        write_desc(&mut ram, 0x1000, 0, 0x4000, 16, VRING_DESC_F_NEXT, 1);
        write_desc(&mut ram, 0x1000, 1, 0x5000, 512, VRING_DESC_F_NEXT, 2);
        write_desc(&mut ram, 0x1000, 2, 0x5200, 512, VRING_DESC_F_NEXT, 3);
        write_desc(&mut ram, 0x1000, 3, 0x6000, 1, VRING_DESC_F_WRITE, 0);
        push_avail(&mut ram, 0x2000, 0, 0);

        let out = blk
            .write_mmio(REG_QUEUE_NOTIFY, 0, Some(&disk), 0, &mut ram)
            .unwrap();
        assert!(out.irq_level);
        assert_eq!(ram.as_slice()[0x6000], VIRTIO_BLK_S_OK);
        assert_eq!(disk.lock().unwrap().stats().dirty_sectors, 2);

        // Flush to commit sectors 4..6 durably.
        hdr[0..4].copy_from_slice(&VIRTIO_BLK_T_FLUSH.to_le_bytes());
        hdr[8..16].copy_from_slice(&0u64.to_le_bytes());
        ram.as_mut_slice()[0x4000..0x4010].copy_from_slice(&hdr);
        ram.as_mut_slice()[0x6000] = 0xFF;
        write_desc(&mut ram, 0x1000, 0, 0x4000, 16, VRING_DESC_F_NEXT, 1);
        write_desc(&mut ram, 0x1000, 1, 0x6000, 1, VRING_DESC_F_WRITE, 0);
        push_avail(&mut ram, 0x2000, 1, 0);
        blk.write_mmio(REG_QUEUE_NOTIFY, 0, Some(&disk), 0, &mut ram)
            .unwrap();
        assert_eq!(ram.as_slice()[0x6000], VIRTIO_BLK_S_OK);
        assert_eq!(disk.lock().unwrap().stats().dirty_sectors, 0);

        // Write an unflushed sector at sector 10, then simulate power loss.
        hdr[0..4].copy_from_slice(&VIRTIO_BLK_T_OUT.to_le_bytes());
        hdr[8..16].copy_from_slice(&10u64.to_le_bytes());
        ram.as_mut_slice()[0x4000..0x4010].copy_from_slice(&hdr);
        ram.as_mut_slice()[0x5000..0x5200].fill(0xCC);
        write_desc(&mut ram, 0x1000, 0, 0x4000, 16, VRING_DESC_F_NEXT, 1);
        write_desc(&mut ram, 0x1000, 1, 0x5000, 512, VRING_DESC_F_NEXT, 2);
        write_desc(&mut ram, 0x1000, 2, 0x6000, 1, VRING_DESC_F_WRITE, 0);
        push_avail(&mut ram, 0x2000, 2, 0);
        blk.write_mmio(REG_QUEUE_NOTIFY, 0, Some(&disk), 0, &mut ram)
            .unwrap();
        disk.lock().unwrap().on_power_loss().unwrap();

        // Read back sectors 4..6 across two writable descriptors: must match flushed bytes.
        hdr[0..4].copy_from_slice(&VIRTIO_BLK_T_IN.to_le_bytes());
        hdr[8..16].copy_from_slice(&4u64.to_le_bytes());
        ram.as_mut_slice()[0x4000..0x4010].copy_from_slice(&hdr);
        ram.as_mut_slice()[0x7000..0x7400].fill(0);
        ram.as_mut_slice()[0x6000] = 0xFF;
        write_desc(&mut ram, 0x1000, 0, 0x4000, 16, VRING_DESC_F_NEXT, 1);
        write_desc(
            &mut ram,
            0x1000,
            1,
            0x7000,
            512,
            VRING_DESC_F_WRITE | VRING_DESC_F_NEXT,
            2,
        );
        write_desc(
            &mut ram,
            0x1000,
            2,
            0x7200,
            512,
            VRING_DESC_F_WRITE | VRING_DESC_F_NEXT,
            3,
        );
        write_desc(&mut ram, 0x1000, 3, 0x6000, 1, VRING_DESC_F_WRITE, 0);
        push_avail(&mut ram, 0x2000, 3, 0);
        blk.write_mmio(REG_QUEUE_NOTIFY, 0, Some(&disk), 0, &mut ram)
            .unwrap();
        assert_eq!(ram.as_slice()[0x6000], VIRTIO_BLK_S_OK);
        assert!(ram.as_slice()[0x7000..0x7200].iter().all(|&b| b == 0xAA));
        assert!(ram.as_slice()[0x7200..0x7400].iter().all(|&b| b == 0x55));

        // Sector 10 was dropped on power loss -> reads as zeros.
        hdr[8..16].copy_from_slice(&10u64.to_le_bytes());
        ram.as_mut_slice()[0x4000..0x4010].copy_from_slice(&hdr);
        ram.as_mut_slice()[0x7000..0x7200].fill(0xEE);
        write_desc(&mut ram, 0x1000, 0, 0x4000, 16, VRING_DESC_F_NEXT, 1);
        write_desc(
            &mut ram,
            0x1000,
            1,
            0x7000,
            512,
            VRING_DESC_F_WRITE | VRING_DESC_F_NEXT,
            2,
        );
        write_desc(&mut ram, 0x1000, 2, 0x6000, 1, VRING_DESC_F_WRITE, 0);
        push_avail(&mut ram, 0x2000, 4, 0);
        blk.write_mmio(REG_QUEUE_NOTIFY, 0, Some(&disk), 0, &mut ram)
            .unwrap();
        assert_eq!(ram.as_slice()[0x6000], VIRTIO_BLK_S_OK);
        assert!(ram.as_slice()[0x7000..0x7200].iter().all(|&b| b == 0));
    }

    #[test]
    fn fault_injection_get_id_unsupp_and_validation() {
        let disk = make_disk(1024 * 1024);
        disk.lock().unwrap().set_faults(DiskFaultConfig {
            seed: 42,
            read_latency_us: 250,
            io_error_ppm: 1_000_000,
            ..Default::default()
        });
        let (mut blk, mut ram) = setup_blk(1024 * 1024);

        // GET_ID ignores io_error_ppm so device probe always succeeds.
        let mut hdr = [0u8; 16];
        hdr[0..4].copy_from_slice(&VIRTIO_BLK_T_GET_ID.to_le_bytes());
        ram.as_mut_slice()[0x4000..0x4010].copy_from_slice(&hdr);
        write_desc(&mut ram, 0x1000, 0, 0x4000, 16, VRING_DESC_F_NEXT, 1);
        write_desc(
            &mut ram,
            0x1000,
            1,
            0x7000,
            20,
            VRING_DESC_F_WRITE | VRING_DESC_F_NEXT,
            2,
        );
        write_desc(&mut ram, 0x1000, 2, 0x6000, 1, VRING_DESC_F_WRITE, 0);
        push_avail(&mut ram, 0x2000, 0, 0);
        blk.write_mmio(REG_QUEUE_NOTIFY, 0, Some(&disk), 0, &mut ram)
            .unwrap();
        assert_eq!(ram.as_slice()[0x6000], VIRTIO_BLK_S_OK);
        assert_eq!(&ram.as_slice()[0x7000..0x700a], b"falsum-vda");

        // Read fails with IOERR and returns sampled latency.
        hdr[0..4].copy_from_slice(&VIRTIO_BLK_T_IN.to_le_bytes());
        ram.as_mut_slice()[0x4000..0x4010].copy_from_slice(&hdr);
        ram.as_mut_slice()[0x7000..0x7200].fill(0x77);
        write_desc(&mut ram, 0x1000, 0, 0x4000, 16, VRING_DESC_F_NEXT, 1);
        write_desc(
            &mut ram,
            0x1000,
            1,
            0x7000,
            512,
            VRING_DESC_F_WRITE | VRING_DESC_F_NEXT,
            2,
        );
        write_desc(&mut ram, 0x1000, 2, 0x6000, 1, VRING_DESC_F_WRITE, 0);
        push_avail(&mut ram, 0x2000, 1, 0);
        let out = blk
            .write_mmio(REG_QUEUE_NOTIFY, 0, Some(&disk), 0, &mut ram)
            .unwrap();
        assert_eq!(out.delay_ns, 250_000);
        assert_eq!(ram.as_slice()[0x6000], VIRTIO_BLK_S_IOERR);
        // Failed read must zero-fill the claimed writable data prefix and report used_len = 513.
        assert!(ram.as_slice()[0x7000..0x7200].iter().all(|&b| b == 0));
        let used_len = u32::from_le_bytes(ram.as_slice()[0x3004 + 8 + 4..0x3004 + 8 + 8].try_into().unwrap());
        assert_eq!(used_len, 513);

        // Unknown request type returns UNSUPP.
        hdr[0..4].copy_from_slice(&99u32.to_le_bytes());
        ram.as_mut_slice()[0x4000..0x4010].copy_from_slice(&hdr);
        write_desc(&mut ram, 0x1000, 0, 0x4000, 16, VRING_DESC_F_NEXT, 1);
        write_desc(&mut ram, 0x1000, 1, 0x6000, 1, VRING_DESC_F_WRITE, 0);
        push_avail(&mut ram, 0x2000, 2, 0);
        blk.write_mmio(REG_QUEUE_NOTIFY, 0, Some(&disk), 0, &mut ram)
            .unwrap();
        assert_eq!(ram.as_slice()[0x6000], VIRTIO_BLK_S_UNSUPP);

        // Snapshot validation rejects invalid queue counts, cursor mismatch, or bad ready sizes.
        let mut snap = blk.snapshot();
        snap.validate().unwrap();
        snap.queues.push(VringState::default());
        assert!(snap.validate().is_err());
        snap.queues.truncate(1);
        snap.queues[0].next_used = snap.queues[0].next_avail.wrapping_add(1);
        assert!(snap.validate().is_err());
        snap.queues[0].next_used = snap.queues[0].next_avail;
        snap.queues[0].num = 6;
        snap.queues[0].ready = true;
        assert!(snap.validate().is_err());
    }

    #[test]
    fn write_through_when_flush_not_negotiated_and_transactional_preflight() {
        let disk = make_disk(1024 * 1024);
        // Negotiate VERSION_1 without VIRTIO_BLK_F_FLUSH: writes must commit durably.
        let (mut blk, mut ram) = setup_blk_with_features(1024 * 1024, 0);
        let mut hdr = [0u8; 16];
        hdr[0..4].copy_from_slice(&VIRTIO_BLK_T_OUT.to_le_bytes());
        hdr[8..16].copy_from_slice(&2u64.to_le_bytes());
        ram.as_mut_slice()[0x4000..0x4010].copy_from_slice(&hdr);
        ram.as_mut_slice()[0x5000..0x5200].fill(0x42);
        write_desc(&mut ram, 0x1000, 0, 0x4000, 16, VRING_DESC_F_NEXT, 1);
        write_desc(&mut ram, 0x1000, 1, 0x5000, 512, VRING_DESC_F_NEXT, 2);
        write_desc(&mut ram, 0x1000, 2, 0x6000, 1, VRING_DESC_F_WRITE, 0);
        push_avail(&mut ram, 0x2000, 0, 0);
        blk.write_mmio(REG_QUEUE_NOTIFY, 0, Some(&disk), 0, &mut ram)
            .unwrap();
        assert_eq!(ram.as_slice()[0x6000], VIRTIO_BLK_S_OK);
        assert_eq!(disk.lock().unwrap().stats().dirty_sectors, 0);
        disk.lock().unwrap().on_power_loss().unwrap();
        let mut readback = [0u8; 512];
        assert!(disk.lock().unwrap().read_sectors(2, &mut readback).unwrap());
        assert!(readback.iter().all(|&b| b == 0x42));

        // Corrupt used ring GPA: write must fail BEFORE mutating disk or next_avail.
        blk.write_mmio(REG_QUEUE_DEVICE_LOW, 0xffff_f000, None, 0, &mut ram)
            .unwrap();
        ram.as_mut_slice()[0x5000..0x5200].fill(0x99);
        push_avail(&mut ram, 0x2000, 1, 0);
        assert!(
            blk.write_mmio(REG_QUEUE_NOTIFY, 0, Some(&disk), 0, &mut ram)
                .is_err()
        );
        assert_eq!(blk.snapshot().queues[0].next_avail, 1);
        assert!(disk.lock().unwrap().read_sectors(2, &mut readback).unwrap());
        assert!(readback.iter().all(|&b| b == 0x42));

        // Avail ring overrun (> queue size) must fail closed without replaying stale entries.
        blk.write_mmio(REG_QUEUE_DEVICE_LOW, 0x3000, None, 0, &mut ram)
            .unwrap();
        ram.as_mut_slice()[0x2002..0x2004].copy_from_slice(&20u16.to_le_bytes());
        assert!(
            blk.write_mmio(REG_QUEUE_NOTIFY, 0, Some(&disk), 0, &mut ram)
                .is_err()
        );
    }

    #[test]
    fn host_backing_errors_abort_mmio_while_guest_bounds_and_faults_return_ioerr() {
        let dir = std::env::temp_dir().join(format!(
            "falsim-virtio-blk-host-err-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let base_path = dir.join("base.img");
        std::fs::write(&base_path, vec![0x33u8; 4096 * 2]).unwrap();
        let disk = Arc::new(Mutex::new(
            VirtualDisk::open_unsealed_for_test(DiskOptions {
                capacity_bytes: 1024 * 1024,
                base_image: Some(base_path.clone()),
                expected_base_hash: None,
                spill_dir: Some(dir.clone()),
            })
            .unwrap(),
        ));
        let (mut blk, mut ram) = setup_blk(1024 * 1024);

        // 1. Out-of-bounds guest read returns VIRTIO_BLK_S_IOERR (not a host Err).
        let mut hdr = [0u8; 16];
        hdr[0..4].copy_from_slice(&VIRTIO_BLK_T_IN.to_le_bytes());
        hdr[8..16].copy_from_slice(&(disk.lock().unwrap().sectors()).to_le_bytes());
        ram.as_mut_slice()[0x4000..0x4010].copy_from_slice(&hdr);
        ram.as_mut_slice()[0x6000] = 0xFF;
        write_desc(&mut ram, 0x1000, 0, 0x4000, 16, VRING_DESC_F_NEXT, 1);
        write_desc(
            &mut ram,
            0x1000,
            1,
            0x7000,
            512,
            VRING_DESC_F_WRITE | VRING_DESC_F_NEXT,
            2,
        );
        write_desc(&mut ram, 0x1000, 2, 0x6000, 1, VRING_DESC_F_WRITE, 0);
        push_avail(&mut ram, 0x2000, 0, 0);
        blk.write_mmio(REG_QUEUE_NOTIFY, 0, Some(&disk), 0, &mut ram)
            .unwrap();
        assert_eq!(ram.as_slice()[0x6000], VIRTIO_BLK_S_IOERR);

        // 2. Buffer a 1-sector dirty write at sector 0 so a flush needs a base-image read.
        hdr[0..4].copy_from_slice(&VIRTIO_BLK_T_OUT.to_le_bytes());
        hdr[8..16].copy_from_slice(&0u64.to_le_bytes());
        ram.as_mut_slice()[0x4000..0x4010].copy_from_slice(&hdr);
        ram.as_mut_slice()[0x5000..0x5200].fill(0xAB);
        ram.as_mut_slice()[0x6000] = 0xFF;
        write_desc(&mut ram, 0x1000, 0, 0x4000, 16, VRING_DESC_F_NEXT, 1);
        write_desc(&mut ram, 0x1000, 1, 0x5000, 512, VRING_DESC_F_NEXT, 2);
        write_desc(&mut ram, 0x1000, 2, 0x6000, 1, VRING_DESC_F_WRITE, 0);
        push_avail(&mut ram, 0x2000, 1, 0);
        blk.write_mmio(REG_QUEUE_NOTIFY, 0, Some(&disk), 0, &mut ram)
            .unwrap();
        assert_eq!(ram.as_slice()[0x6000], VIRTIO_BLK_S_OK);

        // 3. Truncate base image: reading clean sector 8 must return Err, not VIRTIO_BLK_S_IOERR.
        std::fs::write(&base_path, []).unwrap();
        hdr[0..4].copy_from_slice(&VIRTIO_BLK_T_IN.to_le_bytes());
        hdr[8..16].copy_from_slice(&8u64.to_le_bytes());
        ram.as_mut_slice()[0x4000..0x4010].copy_from_slice(&hdr);
        ram.as_mut_slice()[0x6000] = 0xFF;
        write_desc(&mut ram, 0x1000, 0, 0x4000, 16, VRING_DESC_F_NEXT, 1);
        write_desc(
            &mut ram,
            0x1000,
            1,
            0x7000,
            512,
            VRING_DESC_F_WRITE | VRING_DESC_F_NEXT,
            2,
        );
        write_desc(&mut ram, 0x1000, 2, 0x6000, 1, VRING_DESC_F_WRITE, 0);
        push_avail(&mut ram, 0x2000, 2, 0);
        let avail_before_read = blk.snapshot().queues[0].next_avail;
        let read_err = blk
            .write_mmio(REG_QUEUE_NOTIFY, 0, Some(&disk), 0, &mut ram)
            .expect_err("host base read error must abort virtio-blk MMIO");
        assert!(
            format!("{read_err:#}").contains("reading base disk image"),
            "unexpected read error: {read_err:#}"
        );
        assert_eq!(ram.as_slice()[0x6000], 0xFF);
        assert_eq!(blk.snapshot().queues[0].next_avail, avail_before_read);

        // 4. Flush with truncated base must also return Err, not VIRTIO_BLK_S_IOERR.
        hdr[0..4].copy_from_slice(&VIRTIO_BLK_T_FLUSH.to_le_bytes());
        hdr[8..16].copy_from_slice(&0u64.to_le_bytes());
        ram.as_mut_slice()[0x4000..0x4010].copy_from_slice(&hdr);
        ram.as_mut_slice()[0x6000] = 0xFF;
        write_desc(&mut ram, 0x1000, 0, 0x4000, 16, VRING_DESC_F_NEXT, 1);
        write_desc(&mut ram, 0x1000, 1, 0x6000, 1, VRING_DESC_F_WRITE, 0);
        let flush_err = blk
            .write_mmio(REG_QUEUE_NOTIFY, 0, Some(&disk), 0, &mut ram)
            .expect_err("host flush error must abort virtio-blk MMIO");
        assert!(
            format!("{flush_err:#}").contains("reading base disk image"),
            "unexpected flush error: {flush_err:#}"
        );
        assert_eq!(ram.as_slice()[0x6000], 0xFF);
        assert_eq!(blk.snapshot().queues[0].next_avail, avail_before_read);

        // 5. Restore base, swap backing file to read-only: write must return Err, not IOERR.
        std::fs::write(&base_path, vec![0x33u8; 4096 * 2]).unwrap();
        let ro_path = dir.join("ro.bin");
        std::fs::write(&ro_path, vec![0u8; 4096]).unwrap();
        let ro_file = std::fs::File::open(&ro_path).unwrap();
        let orig_fd = disk.lock().unwrap().swap_backing_file_for_test(ro_file);

        hdr[0..4].copy_from_slice(&VIRTIO_BLK_T_OUT.to_le_bytes());
        hdr[8..16].copy_from_slice(&8u64.to_le_bytes());
        ram.as_mut_slice()[0x4000..0x4010].copy_from_slice(&hdr);
        ram.as_mut_slice()[0x5000..0x5200].fill(0xCD);
        ram.as_mut_slice()[0x6000] = 0xFF;
        write_desc(&mut ram, 0x1000, 0, 0x4000, 16, VRING_DESC_F_NEXT, 1);
        write_desc(&mut ram, 0x1000, 1, 0x5000, 512, VRING_DESC_F_NEXT, 2);
        write_desc(&mut ram, 0x1000, 2, 0x6000, 1, VRING_DESC_F_WRITE, 0);
        let write_err = blk
            .write_mmio(REG_QUEUE_NOTIFY, 0, Some(&disk), 0, &mut ram)
            .expect_err("host backing write error must abort virtio-blk MMIO");
        assert!(
            format!("{write_err:#}").contains("writing virtual disk backing block"),
            "unexpected write error: {write_err:#}"
        );
        assert_eq!(ram.as_slice()[0x6000], 0xFF);
        assert_eq!(blk.snapshot().queues[0].next_avail, avail_before_read);

        // Restore writable backing and verify the queued request now succeeds cleanly.
        let _ = disk.lock().unwrap().swap_backing_file_for_test(orig_fd);
        blk.write_mmio(REG_QUEUE_NOTIFY, 0, Some(&disk), 0, &mut ram)
            .unwrap();
        assert_eq!(ram.as_slice()[0x6000], VIRTIO_BLK_S_OK);
        assert_eq!(blk.snapshot().queues[0].next_avail, avail_before_read + 1);

        // 6. Truncated backing file: reading an overlay dirty sector returns Err, not IOERR.
        let empty_path = dir.join("empty.bin");
        std::fs::write(&empty_path, []).unwrap();
        let empty_file = std::fs::File::open(&empty_path).unwrap();
        let orig_fd2 = disk.lock().unwrap().swap_backing_file_for_test(empty_file);
        hdr[0..4].copy_from_slice(&VIRTIO_BLK_T_IN.to_le_bytes());
        hdr[8..16].copy_from_slice(&8u64.to_le_bytes());
        ram.as_mut_slice()[0x4000..0x4010].copy_from_slice(&hdr);
        ram.as_mut_slice()[0x6000] = 0xFF;
        write_desc(&mut ram, 0x1000, 0, 0x4000, 16, VRING_DESC_F_NEXT, 1);
        write_desc(
            &mut ram,
            0x1000,
            1,
            0x7000,
            512,
            VRING_DESC_F_WRITE | VRING_DESC_F_NEXT,
            2,
        );
        write_desc(&mut ram, 0x1000, 2, 0x6000, 1, VRING_DESC_F_WRITE, 0);
        push_avail(&mut ram, 0x2000, 3, 0);
        let backing_read_err = blk
            .write_mmio(REG_QUEUE_NOTIFY, 0, Some(&disk), 0, &mut ram)
            .expect_err("host backing read error must abort virtio-blk MMIO");
        assert!(
            format!("{backing_read_err:#}").contains("reading partial dirty sectors"),
            "unexpected backing read error: {backing_read_err:#}"
        );
        assert_eq!(ram.as_slice()[0x6000], 0xFF);
        assert_eq!(blk.snapshot().queues[0].next_avail, avail_before_read + 1);

        // 7. Fault-injected EIO still returns guest VIRTIO_BLK_S_IOERR even while backing is broken.
        disk.lock().unwrap().set_faults(DiskFaultConfig {
            seed: 9,
            io_error_ppm: 1_000_000,
            ..Default::default()
        });
        blk.write_mmio(REG_QUEUE_NOTIFY, 0, Some(&disk), 0, &mut ram)
            .unwrap();
        assert_eq!(ram.as_slice()[0x6000], VIRTIO_BLK_S_IOERR);
        assert_eq!(disk.lock().unwrap().stats().io_errors_injected, 1);

        let _ = disk.lock().unwrap().swap_backing_file_for_test(orig_fd2);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn event_idx_and_indirect_desc_suppress_irqs_and_roundtrip_snapshot() {
        let disk = make_disk(1024 * 1024);

        // Legacy VirtioBlk (fast_path = false) does not offer EVENT_IDX or INDIRECT_DESC.
        let legacy = VirtioBlk::new(1024 * 1024);
        let legacy_feats = legacy.read_mmio(REG_DEVICE_FEATURES, 4) as u32;
        assert_eq!(legacy_feats & (VIRTIO_RING_F_EVENT_IDX | VIRTIO_RING_F_INDIRECT_DESC), 0);

        // Fast-path VirtioBlk advertises and negotiates EVENT_IDX + INDIRECT_DESC.
        let mut blk = VirtioBlk::with_fast_path(1024 * 1024, true);
        let mut ram = Mapping::anonymous(128 * 1024).unwrap();
        let fast_feats = blk.read_mmio(REG_DEVICE_FEATURES, 4) as u32;
        assert_ne!(fast_feats & VIRTIO_RING_F_EVENT_IDX, 0);
        assert_ne!(fast_feats & VIRTIO_RING_F_INDIRECT_DESC, 0);

        blk.write_mmio(REG_DRIVER_FEATURES_SEL, 0, None, 0, &mut ram)
            .unwrap();
        blk.write_mmio(REG_DRIVER_FEATURES, fast_feats, None, 0, &mut ram)
            .unwrap();
        blk.write_mmio(REG_DRIVER_FEATURES_SEL, 1, None, 0, &mut ram)
            .unwrap();
        blk.write_mmio(
            REG_DRIVER_FEATURES,
            VIRTIO_F_VERSION_1_HIGH,
            None,
            0,
            &mut ram,
        )
        .unwrap();
        blk.write_mmio(REG_STATUS, STATUS_FEATURES_OK, None, 0, &mut ram)
            .unwrap();
        assert_ne!(blk.read_mmio(REG_STATUS, 4) as u32 & STATUS_FEATURES_OK, 0);
        blk.write_mmio(REG_QUEUE_SEL, 0, None, 0, &mut ram).unwrap();
        blk.write_mmio(REG_QUEUE_NUM, 8, None, 0, &mut ram).unwrap();
        blk.write_mmio(REG_QUEUE_DESC_LOW, 0x1000, None, 0, &mut ram)
            .unwrap();
        blk.write_mmio(REG_QUEUE_DRIVER_LOW, 0x2000, None, 0, &mut ram)
            .unwrap();
        blk.write_mmio(REG_QUEUE_DEVICE_LOW, 0x3000, None, 0, &mut ram)
            .unwrap();
        blk.write_mmio(REG_QUEUE_READY, 1, None, 0, &mut ram).unwrap();
        blk.write_mmio(
            REG_STATUS,
            STATUS_FEATURES_OK | STATUS_DRIVER_OK,
            None,
            0,
            &mut ram,
        )
        .unwrap();

        // Set driver used_event = 1 (suppresses IRQ on used_idx 0 -> 1).
        let used_event_off = 0x2000 + 4 + 8 * 2;
        let avail_event_off = 0x3000 + 4 + 8 * 8;
        ram.as_mut_slice()[used_event_off..used_event_off + 2]
            .copy_from_slice(&1u16.to_le_bytes());

        // Submit a 1-sector write using an indirect descriptor table at 0x8000.
        let mut hdr = [0u8; 16];
        hdr[0..4].copy_from_slice(&VIRTIO_BLK_T_OUT.to_le_bytes());
        hdr[8..16].copy_from_slice(&2u64.to_le_bytes());
        ram.as_mut_slice()[0x4000..0x4010].copy_from_slice(&hdr);
        ram.as_mut_slice()[0x5000..0x5200].fill(0x3C);
        ram.as_mut_slice()[0x6000] = 0xFF;

        write_desc(&mut ram, 0x8000, 0, 0x4000, 16, VRING_DESC_F_NEXT, 1);
        write_desc(&mut ram, 0x8000, 1, 0x5000, 512, VRING_DESC_F_NEXT, 2);
        write_desc(&mut ram, 0x8000, 2, 0x6000, 1, VRING_DESC_F_WRITE, 0);
        write_desc(
            &mut ram,
            0x1000,
            0,
            0x8000,
            48,
            crate::virtio_mmio::VRING_DESC_F_INDIRECT,
            0,
        );
        push_avail(&mut ram, 0x2000, 0, 0);

        let out = blk
            .write_mmio(REG_QUEUE_NOTIFY, 0, Some(&disk), 0, &mut ram)
            .unwrap();
        assert_eq!(ram.as_slice()[0x6000], VIRTIO_BLK_S_OK);
        assert!(
            !out.irq_level,
            "IRQ must be suppressed when used_idx 0 -> 1 does not cross used_event=1"
        );
        let avail_ev = u16::from_le_bytes([
            ram.as_slice()[avail_event_off],
            ram.as_slice()[avail_event_off + 1],
        ]);
        assert_eq!(avail_ev, 1);

        // Snapshot and restore mid-stream, then submit request 1 (used_idx 1 -> 2 crosses used_event=1).
        let snap = blk.snapshot();
        snap.validate().unwrap();
        let mut blk2 = VirtioBlk::with_fast_path(1024 * 1024, true);
        blk2.restore(&snap);

        hdr[0..4].copy_from_slice(&VIRTIO_BLK_T_IN.to_le_bytes());
        ram.as_mut_slice()[0x4000..0x4010].copy_from_slice(&hdr);
        ram.as_mut_slice()[0x7000..0x7200].fill(0);
        ram.as_mut_slice()[0x6000] = 0xFF;
        write_desc(&mut ram, 0x8000, 0, 0x4000, 16, VRING_DESC_F_NEXT, 1);
        write_desc(
            &mut ram,
            0x8000,
            1,
            0x7000,
            512,
            VRING_DESC_F_WRITE | VRING_DESC_F_NEXT,
            2,
        );
        write_desc(&mut ram, 0x8000, 2, 0x6000, 1, VRING_DESC_F_WRITE, 0);
        push_avail(&mut ram, 0x2000, 1, 0);

        let out2 = blk2
            .write_mmio(REG_QUEUE_NOTIFY, 0, Some(&disk), 0, &mut ram)
            .unwrap();
        assert_eq!(ram.as_slice()[0x6000], VIRTIO_BLK_S_OK);
        assert!(ram.as_slice()[0x7000..0x7200].iter().all(|&b| b == 0x3C));
        assert!(
            out2.irq_level,
            "IRQ must fire when used_idx 1 -> 2 crosses used_event=1"
        );
        let avail_ev2 = u16::from_le_bytes([
            ram.as_slice()[avail_event_off],
            ram.as_slice()[avail_event_off + 1],
        ]);
        assert_eq!(avail_ev2, 2);

        // Snapshot feature validation rejects fast-path bits on a legacy manifest.
        let snap2 = blk2.snapshot();
        snap2.validate_features(true).unwrap();
        assert!(snap2.validate_features(false).is_err());

        // Rejected feature negotiation must not activate EVENT_IDX or INDIRECT_DESC.
        let mut legacy_blk = VirtioBlk::new(1024 * 1024);
        legacy_blk
            .write_mmio(REG_DRIVER_FEATURES_SEL, 0, None, 0, &mut ram)
            .unwrap();
        legacy_blk
            .write_mmio(
                REG_DRIVER_FEATURES,
                OFFERED_FAST_FEATURES_LOW,
                None,
                0,
                &mut ram,
            )
            .unwrap();
        legacy_blk
            .write_mmio(REG_DRIVER_FEATURES_SEL, 1, None, 0, &mut ram)
            .unwrap();
        legacy_blk
            .write_mmio(REG_DRIVER_FEATURES, VIRTIO_F_VERSION_1_HIGH, None, 0, &mut ram)
            .unwrap();
        legacy_blk
            .write_mmio(REG_STATUS, STATUS_FEATURES_OK, None, 0, &mut ram)
            .unwrap();
        assert_eq!(legacy_blk.read_mmio(REG_STATUS, 4) as u32 & STATUS_FEATURES_OK, 0);
        assert!(!legacy_blk.event_idx_enabled());
        assert!(!legacy_blk.indirect_desc_enabled());
    }

    #[test]
    fn mid_batch_host_error_preserves_irq_and_avail_event_for_committed_prefix() {
        let dir = std::env::temp_dir().join(format!(
            "falsim-vblk-midbatch-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let base_path = dir.join("base.img");
        std::fs::write(&base_path, vec![0u8; 64 * 1024]).unwrap();
        let opts = DiskOptions {
            base_image: Some(base_path),
            spill_dir: Some(dir.clone()),
            ..Default::default()
        };
        let disk = Arc::new(Mutex::new(VirtualDisk::open(opts).unwrap()));

        let mut blk = VirtioBlk::with_fast_path(64 * 1024, true);
        let mut ram = Mapping::anonymous(128 * 1024).unwrap();
        blk.write_mmio(REG_DRIVER_FEATURES_SEL, 0, None, 0, &mut ram)
            .unwrap();
        blk.write_mmio(
            REG_DRIVER_FEATURES,
            OFFERED_FAST_FEATURES_LOW,
            None,
            0,
            &mut ram,
        )
        .unwrap();
        blk.write_mmio(REG_DRIVER_FEATURES_SEL, 1, None, 0, &mut ram)
            .unwrap();
        blk.write_mmio(REG_DRIVER_FEATURES, VIRTIO_F_VERSION_1_HIGH, None, 0, &mut ram)
            .unwrap();
        blk.write_mmio(
            REG_STATUS,
            STATUS_FEATURES_OK | STATUS_DRIVER_OK,
            None,
            0,
            &mut ram,
        )
        .unwrap();
        blk.write_mmio(REG_QUEUE_SEL, 0, None, 0, &mut ram).unwrap();
        blk.write_mmio(REG_QUEUE_NUM, 8, None, 0, &mut ram).unwrap();
        blk.write_mmio(REG_QUEUE_DESC_LOW, 0x1000, None, 0, &mut ram)
            .unwrap();
        blk.write_mmio(REG_QUEUE_DRIVER_LOW, 0x2000, None, 0, &mut ram)
            .unwrap();
        blk.write_mmio(REG_QUEUE_DEVICE_LOW, 0x3000, None, 0, &mut ram)
            .unwrap();
        blk.write_mmio(REG_QUEUE_READY, 1, None, 0, &mut ram).unwrap();

        // Replace backing file with a read-only fd so request 1 (OUT) fails with
        // a host backing write error while request 0 (GET_ID) succeeds.
        let ro_path = dir.join("ro.img");
        std::fs::write(&ro_path, vec![0u8; 64 * 1024]).unwrap();
        let ro_file = std::fs::File::open(&ro_path).unwrap();
        let orig_fd = disk.lock().unwrap().swap_backing_file_for_test(ro_file);

        // Request 0 (head 0): GET_ID (succeeds without touching backing file).
        let mut hdr0 = [0u8; 16];
        hdr0[0..4].copy_from_slice(&VIRTIO_BLK_T_GET_ID.to_le_bytes());
        ram.as_mut_slice()[0x4000..0x4010].copy_from_slice(&hdr0);
        write_desc(&mut ram, 0x1000, 0, 0x4000, 16, VRING_DESC_F_NEXT, 1);
        write_desc(&mut ram, 0x1000, 1, 0x5000, 21, VRING_DESC_F_WRITE, 0);

        // Request 1 (head 2): OUT sector 0 (fails writing to read-only backing fd).
        let mut hdr1 = [0u8; 16];
        hdr1[0..4].copy_from_slice(&VIRTIO_BLK_T_OUT.to_le_bytes());
        ram.as_mut_slice()[0x4100..0x4110].copy_from_slice(&hdr1);
        ram.as_mut_slice()[0x6000..0x6200].fill(0xAB);
        write_desc(&mut ram, 0x1000, 2, 0x4100, 16, VRING_DESC_F_NEXT, 3);
        write_desc(&mut ram, 0x1000, 3, 0x6000, 512, VRING_DESC_F_NEXT, 4);
        write_desc(&mut ram, 0x1000, 4, 0x7000, 1, VRING_DESC_F_WRITE, 0);

        // used_event = 0: request 0 crossing 0 -> 1 MUST raise IRQ even though request 1 errors.
        let used_event_off = 0x2000 + 4 + 8 * 2;
        let avail_event_off = 0x3000 + 4 + 8 * 8;
        ram.as_mut_slice()[used_event_off..used_event_off + 2]
            .copy_from_slice(&0u16.to_le_bytes());
        push_avail(&mut ram, 0x2000, 0, 0);
        push_avail(&mut ram, 0x2000, 1, 2);

        assert!(
            blk.write_mmio(REG_QUEUE_NOTIFY, 0, Some(&disk), 0, &mut ram)
                .is_err()
        );
        assert!(
            blk.irq_pending(),
            "committed request 0 must still assert INT_VRING when request 1 errors"
        );
        assert_eq!(
            u16::from_le_bytes([
                ram.as_slice()[avail_event_off],
                ram.as_slice()[avail_event_off + 1]
            ]),
            1
        );

        let _ = disk.lock().unwrap().swap_backing_file_for_test(orig_fd);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn notify_queue_sync_suppresses_vring_irq_while_completing_used_ring() {
        let mut blk = VirtioBlk::with_fast_path(64 * 1024, true);
        let mut ram = Mapping::anonymous(128 * 1024).unwrap();
        blk.write_mmio(REG_DRIVER_FEATURES_SEL, 0, None, 0, &mut ram)
            .unwrap();
        blk.write_mmio(REG_DRIVER_FEATURES, OFFERED_FAST_FEATURES_LOW, None, 0, &mut ram)
            .unwrap();
        blk.write_mmio(REG_DRIVER_FEATURES_SEL, 1, None, 0, &mut ram)
            .unwrap();
        blk.write_mmio(REG_DRIVER_FEATURES, VIRTIO_F_VERSION_1_HIGH, None, 0, &mut ram)
            .unwrap();
        blk.write_mmio(
            REG_STATUS,
            STATUS_FEATURES_OK | STATUS_DRIVER_OK,
            None,
            0,
            &mut ram,
        )
        .unwrap();
        blk.write_mmio(REG_QUEUE_SEL, 0, None, 0, &mut ram).unwrap();
        blk.write_mmio(REG_QUEUE_NUM, 8, None, 0, &mut ram).unwrap();
        blk.write_mmio(REG_QUEUE_DESC_LOW, 0x1000, None, 0, &mut ram)
            .unwrap();
        blk.write_mmio(REG_QUEUE_DRIVER_LOW, 0x2000, None, 0, &mut ram)
            .unwrap();
        blk.write_mmio(REG_QUEUE_DEVICE_LOW, 0x3000, None, 0, &mut ram)
            .unwrap();
        blk.write_mmio(REG_QUEUE_READY, 1, None, 0, &mut ram).unwrap();

        let mut hdr = [0u8; 16];
        hdr[0..4].copy_from_slice(&VIRTIO_BLK_T_GET_ID.to_le_bytes());
        ram.as_mut_slice()[0x4000..0x4010].copy_from_slice(&hdr);
        write_desc(&mut ram, 0x1000, 0, 0x4000, 16, VRING_DESC_F_NEXT, 1);
        write_desc(&mut ram, 0x1000, 1, 0x5000, 21, VRING_DESC_F_WRITE, 0);
        push_avail(&mut ram, 0x2000, 0, 0);

        let sync_out = blk.notify_queue(0, true, None, 0, &mut ram).unwrap();
        assert!(!sync_out.irq_level);
        assert!(!blk.irq_pending());
        assert_eq!(blk.take_interrupt_status(), 0);
        assert_eq!(
            u16::from_le_bytes([ram.as_slice()[0x3002], ram.as_slice()[0x3003]]),
            1
        );
        assert_eq!(&ram.as_slice()[0x5000..0x500a], b"falsum-vda");
        assert_eq!(ram.as_slice()[0x5014], VIRTIO_BLK_S_OK);

        // Non-sync notify still raises INT_VRING and take_interrupt_status drains it.
        ram.as_mut_slice()[0x2000 + 4 + 8 * 2..0x2000 + 4 + 8 * 2 + 2]
            .copy_from_slice(&1u16.to_le_bytes());
        push_avail(&mut ram, 0x2000, 1, 0);
        let async_out = blk.notify_queue(0, false, None, 0, &mut ram).unwrap();
        assert!(async_out.irq_level);
        assert_eq!(blk.take_interrupt_status(), INT_VRING);
        assert!(!blk.irq_pending());
    }

    #[test]
    fn read_only_root_blk_reads_with_zero_delay_exposes_root_serial_and_rejects_writes() {
        #[derive(Debug)]
        struct MemRo(Vec<u8>);
        impl crate::ro_block::ReadOnlyBlock for MemRo {
            fn len(&self) -> u64 {
                self.0.len() as u64
            }
            fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> Result<()> {
                let start = usize::try_from(offset)?;
                let end = start + buf.len();
                if end > self.0.len() {
                    anyhow::bail!("read out of bounds");
                }
                buf.copy_from_slice(&self.0[start..end]);
                Ok(())
            }
        }

        let mut img = vec![0u8; 64 * 1024];
        img[1024..1028].copy_from_slice(&0xE0F5_E1E2u32.to_le_bytes());
        let ro = MemRo(img);

        let mut blk = VirtioBlk::new_read_only(64 * 1024, false);
        assert!(blk.read_only);
        assert_eq!(blk.offered_features_low() & VIRTIO_BLK_F_RO, VIRTIO_BLK_F_RO);
        assert_eq!(blk.offered_features_low() & VIRTIO_BLK_F_FLUSH, 0);

        let mut ram = Mapping::anonymous(128 * 1024).unwrap();
        blk.write_mmio_ro(REG_DRIVER_FEATURES_SEL, 0, &ro, 0, &mut ram)
            .unwrap();
        blk.write_mmio_ro(
            REG_DRIVER_FEATURES,
            OFFERED_RO_FEATURES_LOW,
            &ro,
            0,
            &mut ram,
        )
        .unwrap();
        blk.write_mmio_ro(REG_DRIVER_FEATURES_SEL, 1, &ro, 0, &mut ram)
            .unwrap();
        blk.write_mmio_ro(
            REG_DRIVER_FEATURES,
            VIRTIO_F_VERSION_1_HIGH,
            &ro,
            0,
            &mut ram,
        )
        .unwrap();
        blk.write_mmio_ro(REG_STATUS, 0x0f, &ro, 0, &mut ram)
            .unwrap();
        blk.write_mmio_ro(REG_QUEUE_SEL, 0, &ro, 0, &mut ram)
            .unwrap();
        blk.write_mmio_ro(REG_QUEUE_NUM, 8, &ro, 0, &mut ram)
            .unwrap();
        blk.write_mmio_ro(REG_QUEUE_DESC_LOW, 0x1000, &ro, 0, &mut ram)
            .unwrap();
        blk.write_mmio_ro(REG_QUEUE_DRIVER_LOW, 0x2000, &ro, 0, &mut ram)
            .unwrap();
        blk.write_mmio_ro(REG_QUEUE_DEVICE_LOW, 0x3000, &ro, 0, &mut ram)
            .unwrap();
        blk.write_mmio_ro(REG_QUEUE_READY, 1, &ro, 0, &mut ram)
            .unwrap();

        // 1. GET_ID returns ROOT_DEVICE_SERIAL ("falsim-root").
        let mut hdr = [0u8; 16];
        hdr[0..4].copy_from_slice(&VIRTIO_BLK_T_GET_ID.to_le_bytes());
        ram.as_mut_slice()[0x4000..0x4010].copy_from_slice(&hdr);
        write_desc(&mut ram, 0x1000, 0, 0x4000, 16, VRING_DESC_F_NEXT, 1);
        write_desc(&mut ram, 0x1000, 1, 0x5000, 21, VRING_DESC_F_WRITE, 0);
        push_avail(&mut ram, 0x2000, 0, 0);
        let outcome = blk
            .write_mmio_ro(REG_QUEUE_NOTIFY, 0, &ro, 0, &mut ram)
            .unwrap();
        assert_eq!(outcome.delay_ns, 0);
        assert_eq!(&ram.as_slice()[0x5000..0x5000 + ROOT_DEVICE_SERIAL.len()], ROOT_DEVICE_SERIAL);
        assert_eq!(ram.as_slice()[0x5014], VIRTIO_BLK_S_OK);

        // 2. IN sector 2 reads EROFS magic at offset 1024 with zero delay.
        hdr = [0u8; 16];
        hdr[0..4].copy_from_slice(&VIRTIO_BLK_T_IN.to_le_bytes());
        hdr[8..16].copy_from_slice(&2u64.to_le_bytes());
        ram.as_mut_slice()[0x4100..0x4110].copy_from_slice(&hdr);
        write_desc(&mut ram, 0x1000, 2, 0x4100, 16, VRING_DESC_F_NEXT, 3);
        write_desc(&mut ram, 0x1000, 3, 0x6000, 512, VRING_DESC_F_NEXT | VRING_DESC_F_WRITE, 4);
        write_desc(&mut ram, 0x1000, 4, 0x6200, 1, VRING_DESC_F_WRITE, 0);
        push_avail(&mut ram, 0x2000, 1, 2);
        let outcome = blk
            .write_mmio_ro(REG_QUEUE_NOTIFY, 0, &ro, 0, &mut ram)
            .unwrap();
        assert_eq!(outcome.delay_ns, 0);
        assert_eq!(
            u32::from_le_bytes(ram.as_slice()[0x6000..0x6004].try_into().unwrap()),
            0xE0F5_E1E2
        );
        assert_eq!(ram.as_slice()[0x6200], VIRTIO_BLK_S_OK);

        // 3. OUT is rejected with VIRTIO_BLK_S_IOERR.
        hdr = [0u8; 16];
        hdr[0..4].copy_from_slice(&VIRTIO_BLK_T_OUT.to_le_bytes());
        ram.as_mut_slice()[0x4200..0x4210].copy_from_slice(&hdr);
        write_desc(&mut ram, 0x1000, 5, 0x4200, 16, VRING_DESC_F_NEXT, 6);
        write_desc(&mut ram, 0x1000, 6, 0x7000, 512, VRING_DESC_F_NEXT, 7);
        write_desc(&mut ram, 0x1000, 7, 0x7200, 1, VRING_DESC_F_WRITE, 0);
        push_avail(&mut ram, 0x2000, 2, 5);
        blk.write_mmio_ro(REG_QUEUE_NOTIFY, 0, &ro, 0, &mut ram)
            .unwrap();
        assert_eq!(ram.as_slice()[0x7200], VIRTIO_BLK_S_IOERR);

        // 4. Snapshot validates for read-only and rejects as writable (and vice versa).
        let snap = blk.snapshot();
        assert!(snap.validate_features_for(false, true).is_ok());
        assert!(snap.validate_features_for(false, false).is_err());
    }

    #[test]
    fn stall_holds_requests_across_snapshot_and_drains_on_unstall() {
        let mut ram = Mapping::anonymous(64 * 1024).unwrap();
        let disk = Arc::new(Mutex::new(VirtualDisk::new(1)));
        let mut blk = VirtioBlk::new(1024 * 1024);

        blk.write_mmio(REG_STATUS, 0x0f, Some(&disk), 0, &mut ram)
            .unwrap();
        blk.write_mmio(REG_QUEUE_SEL, 0, Some(&disk), 0, &mut ram)
            .unwrap();
        blk.write_mmio(REG_QUEUE_NUM, 8, Some(&disk), 0, &mut ram)
            .unwrap();
        blk.write_mmio(REG_QUEUE_DESC_LOW, 0x1000, Some(&disk), 0, &mut ram)
            .unwrap();
        blk.write_mmio(REG_QUEUE_DRIVER_LOW, 0x2000, Some(&disk), 0, &mut ram)
            .unwrap();
        blk.write_mmio(REG_QUEUE_DEVICE_LOW, 0x3000, Some(&disk), 0, &mut ram)
            .unwrap();
        blk.write_mmio(REG_QUEUE_READY, 1, Some(&disk), 0, &mut ram)
            .unwrap();

        // Stall the disk before queuing a write + read pair.
        let stall_out = blk.set_stalled(true, Some(&disk), 0, &mut ram).unwrap();
        assert_eq!(stall_out.completed, 0);
        assert!(blk.is_stalled());

        // Req 0: WRITE 512 bytes of 0x5A to sector 0.
        let mut hdr = [0u8; 16];
        hdr[0..4].copy_from_slice(&VIRTIO_BLK_T_OUT.to_le_bytes());
        ram.as_mut_slice()[0x4000..0x4010].copy_from_slice(&hdr);
        ram.as_mut_slice()[0x4100..0x4300].fill(0x5A);
        ram.as_mut_slice()[0x4300] = 0xFF;
        write_desc(&mut ram, 0x1000, 0, 0x4000, 16, VRING_DESC_F_NEXT, 1);
        write_desc(&mut ram, 0x1000, 1, 0x4100, 512, VRING_DESC_F_NEXT, 2);
        write_desc(&mut ram, 0x1000, 2, 0x4300, 1, VRING_DESC_F_WRITE, 0);
        push_avail(&mut ram, 0x2000, 0, 0);

        // Req 1: READ 512 bytes from sector 0.
        hdr[0..4].copy_from_slice(&VIRTIO_BLK_T_IN.to_le_bytes());
        ram.as_mut_slice()[0x5000..0x5010].copy_from_slice(&hdr);
        ram.as_mut_slice()[0x5100..0x5300].fill(0x00);
        ram.as_mut_slice()[0x5300] = 0xFF;
        write_desc(&mut ram, 0x1000, 3, 0x5000, 16, VRING_DESC_F_NEXT, 4);
        write_desc(
            &mut ram,
            0x1000,
            4,
            0x5100,
            512,
            VRING_DESC_F_NEXT | VRING_DESC_F_WRITE,
            5,
        );
        write_desc(&mut ram, 0x1000, 5, 0x5300, 1, VRING_DESC_F_WRITE, 0);
        push_avail(&mut ram, 0x2000, 1, 3);

        // Notify while stalled: nothing executes or raises IRQ.
        let notify_out = blk
            .write_mmio(REG_QUEUE_NOTIFY, 0, Some(&disk), 0, &mut ram)
            .unwrap();
        assert_eq!(notify_out.completed, 0);
        assert!(!notify_out.irq_level);
        assert_eq!(ram.as_slice()[0x4300], 0xFF);
        assert_eq!(ram.as_slice()[0x5300], 0xFF);

        // Snapshot taken mid-stall validates cleanly and preserves stalled flag.
        let snap = blk.snapshot();
        assert!(snap.stalled);
        assert_eq!(snap.queues[0].next_avail, 0);
        assert_eq!(snap.queues[0].next_used, 0);
        snap.validate().unwrap();

        let mut restored = VirtioBlk::new(1024 * 1024);
        restored.restore(&snap);
        assert!(restored.is_stalled());

        // Unstalling drains both queued requests and raises INT_VRING.
        let unstall_out = restored
            .set_stalled(false, Some(&disk), 0, &mut ram)
            .unwrap();
        assert_eq!(unstall_out.completed, 2);
        assert!(unstall_out.irq_level);
        assert!(!unstall_out.dirty_pages.is_empty());
        assert!(!restored.is_stalled());
        assert_eq!(ram.as_slice()[0x4300], VIRTIO_BLK_S_OK);
        assert_eq!(ram.as_slice()[0x5300], VIRTIO_BLK_S_OK);
        assert_eq!(&ram.as_slice()[0x5100..0x5300], &[0x5Au8; 512]);
    }

    #[test]
    fn arm_after_mount_and_fail_writes_only_gate_virtio_blk_ioerr() {
        let mut ram = Mapping::anonymous(64 * 1024).unwrap();
        let disk = Arc::new(Mutex::new(VirtualDisk::new(1)));
        disk.lock().unwrap().set_faults(DiskFaultConfig {
            io_error_ppm: 1_000_000,
            arm_after_mount: true,
            fail_writes_only: true,
            ..DiskFaultConfig::default()
        });
        let mut blk = VirtioBlk::new(1024 * 1024);
        blk.write_mmio(REG_STATUS, 0x0f, Some(&disk), 0, &mut ram)
            .unwrap();
        blk.write_mmio(REG_QUEUE_SEL, 0, Some(&disk), 0, &mut ram)
            .unwrap();
        blk.write_mmio(REG_QUEUE_NUM, 8, Some(&disk), 0, &mut ram)
            .unwrap();
        blk.write_mmio(REG_QUEUE_DESC_LOW, 0x1000, Some(&disk), 0, &mut ram)
            .unwrap();
        blk.write_mmio(REG_QUEUE_DRIVER_LOW, 0x2000, Some(&disk), 0, &mut ram)
            .unwrap();
        blk.write_mmio(REG_QUEUE_DEVICE_LOW, 0x3000, Some(&disk), 0, &mut ram)
            .unwrap();
        blk.write_mmio(REG_QUEUE_READY, 1, Some(&disk), 0, &mut ram)
            .unwrap();

        // Pre-mount write succeeds despite io_error_ppm = 1_000_000.
        let mut hdr = [0u8; 16];
        hdr[0..4].copy_from_slice(&VIRTIO_BLK_T_OUT.to_le_bytes());
        ram.as_mut_slice()[0x4000..0x4010].copy_from_slice(&hdr);
        ram.as_mut_slice()[0x4100..0x4300].fill(0x33);
        write_desc(&mut ram, 0x1000, 0, 0x4000, 16, VRING_DESC_F_NEXT, 1);
        write_desc(&mut ram, 0x1000, 1, 0x4100, 512, VRING_DESC_F_NEXT, 2);
        write_desc(&mut ram, 0x1000, 2, 0x4300, 1, VRING_DESC_F_WRITE, 0);
        push_avail(&mut ram, 0x2000, 0, 0);
        blk.write_mmio(REG_QUEUE_NOTIFY, 0, Some(&disk), 0, &mut ram)
            .unwrap();
        assert_eq!(ram.as_slice()[0x4300], VIRTIO_BLK_S_OK);

        // Post-mount: reads succeed (fail_writes_only), writes fail with IOERR.
        disk.lock().unwrap().set_mounted(true);
        hdr[0..4].copy_from_slice(&VIRTIO_BLK_T_IN.to_le_bytes());
        ram.as_mut_slice()[0x4400..0x4410].copy_from_slice(&hdr);
        write_desc(&mut ram, 0x1000, 3, 0x4400, 16, VRING_DESC_F_NEXT, 4);
        write_desc(
            &mut ram,
            0x1000,
            4,
            0x4500,
            512,
            VRING_DESC_F_NEXT | VRING_DESC_F_WRITE,
            5,
        );
        write_desc(&mut ram, 0x1000, 5, 0x4700, 1, VRING_DESC_F_WRITE, 0);
        push_avail(&mut ram, 0x2000, 1, 3);
        blk.write_mmio(REG_QUEUE_NOTIFY, 0, Some(&disk), 0, &mut ram)
            .unwrap();
        assert_eq!(ram.as_slice()[0x4700], VIRTIO_BLK_S_OK);
        assert_eq!(&ram.as_slice()[0x4500..0x4700], &[0x33u8; 512]);

        hdr[0..4].copy_from_slice(&VIRTIO_BLK_T_OUT.to_le_bytes());
        ram.as_mut_slice()[0x4800..0x4810].copy_from_slice(&hdr);
        write_desc(&mut ram, 0x1000, 6, 0x4800, 16, VRING_DESC_F_NEXT, 7);
        write_desc(&mut ram, 0x1000, 7, 0x4100, 512, VRING_DESC_F_NEXT, 0);
        // Use desc 0..2 reused safely via desc 6,7,0? No, just overwrite desc 0 for status.
        write_desc(&mut ram, 0x1000, 0, 0x4900, 1, VRING_DESC_F_WRITE, 0);
        write_desc(&mut ram, 0x1000, 7, 0x4100, 512, VRING_DESC_F_NEXT, 0);
        push_avail(&mut ram, 0x2000, 2, 6);
        blk.write_mmio(REG_QUEUE_NOTIFY, 0, Some(&disk), 0, &mut ram)
            .unwrap();
        assert_eq!(ram.as_slice()[0x4900], VIRTIO_BLK_S_IOERR);
    }

    #[test]
    fn unstall_error_preserves_committed_prefix_delay_dirty_pages_and_restores_stalled() {
        let dir = std::env::temp_dir().join(format!(
            "falsim-vblk-unstall-err-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let base_path = dir.join("base.img");
        std::fs::write(&base_path, vec![0x42u8; 64 * 1024]).unwrap();
        let opts = DiskOptions {
            base_image: Some(base_path),
            spill_dir: Some(dir.clone()),
            ..Default::default()
        };
        let disk = Arc::new(Mutex::new(VirtualDisk::open(opts).unwrap()));
        disk.lock().unwrap().set_faults(DiskFaultConfig {
            seed: 42,
            read_latency_us: 250,
            write_latency_us: 100,
            jitter_us: 50,
            ..DiskFaultConfig::default()
        });

        let mut ram = Mapping::anonymous(64 * 1024).unwrap();
        let mut blk = VirtioBlk::new(64 * 1024);
        blk.write_mmio(REG_STATUS, 0x0f, Some(&disk), 0, &mut ram)
            .unwrap();
        blk.write_mmio(REG_QUEUE_SEL, 0, Some(&disk), 0, &mut ram)
            .unwrap();
        blk.write_mmio(REG_QUEUE_NUM, 8, Some(&disk), 0, &mut ram)
            .unwrap();
        blk.write_mmio(REG_QUEUE_DESC_LOW, 0x1000, Some(&disk), 0, &mut ram)
            .unwrap();
        blk.write_mmio(REG_QUEUE_DRIVER_LOW, 0x2000, Some(&disk), 0, &mut ram)
            .unwrap();
        blk.write_mmio(REG_QUEUE_DEVICE_LOW, 0x3000, Some(&disk), 0, &mut ram)
            .unwrap();
        blk.write_mmio(REG_QUEUE_READY, 1, Some(&disk), 0, &mut ram)
            .unwrap();

        blk.set_stalled(true, Some(&disk), 0, &mut ram).unwrap();

        // Replace backing file with a read-only fd so request 0 (READ, 250us)
        // commits while request 1 (WRITE) fails with a host backing error.
        let ro_path = dir.join("ro.img");
        std::fs::write(&ro_path, vec![0u8; 64 * 1024]).unwrap();
        let ro_file = std::fs::File::open(&ro_path).unwrap();
        let orig_fd = disk.lock().unwrap().swap_backing_file_for_test(ro_file);

        // Request 0: READ sector 0 (succeeds with 250us latency).
        let mut hdr0 = [0u8; 16];
        hdr0[0..4].copy_from_slice(&VIRTIO_BLK_T_IN.to_le_bytes());
        ram.as_mut_slice()[0x4000..0x4010].copy_from_slice(&hdr0);
        write_desc(&mut ram, 0x1000, 0, 0x4000, 16, VRING_DESC_F_NEXT, 1);
        write_desc(
            &mut ram,
            0x1000,
            1,
            0x4100,
            512,
            VRING_DESC_F_NEXT | VRING_DESC_F_WRITE,
            2,
        );
        write_desc(&mut ram, 0x1000, 2, 0x4300, 1, VRING_DESC_F_WRITE, 0);
        push_avail(&mut ram, 0x2000, 0, 0);

        // Request 1: WRITE sector 0 (fails on read-only backing fd after request 0 commits).
        let mut hdr1 = [0u8; 16];
        hdr1[0..4].copy_from_slice(&VIRTIO_BLK_T_OUT.to_le_bytes());
        ram.as_mut_slice()[0x4400..0x4410].copy_from_slice(&hdr1);
        ram.as_mut_slice()[0x4500..0x4700].fill(0x77);
        write_desc(&mut ram, 0x1000, 3, 0x4400, 16, VRING_DESC_F_NEXT, 4);
        write_desc(&mut ram, 0x1000, 4, 0x4500, 512, VRING_DESC_F_NEXT, 5);
        write_desc(&mut ram, 0x1000, 5, 0x4700, 1, VRING_DESC_F_WRITE, 0);
        push_avail(&mut ram, 0x2000, 1, 3);

        blk.write_mmio(REG_QUEUE_NOTIFY, 0, Some(&disk), 0, &mut ram)
            .unwrap();

        // Unstall fails on request 1 but exposes ONLY request 0's committed
        // prefix delay/RNG/stats and restores stalled=true (#8311, #8314, #8336).
        let (partial, _err) = blk
            .set_stalled(false, Some(&disk), 0, &mut ram)
            .expect_err("second queued request must fail on read-only backing fd");
        assert!(blk.is_stalled());
        assert_eq!(partial.completed, 1);
        assert!(
            (250_000..=300_000).contains(&partial.delay_ns),
            "failed write latency must not be charged: got {}",
            partial.delay_ns
        );
        assert_eq!(disk.lock().unwrap().stats().total_delay_ns, partial.delay_ns);
        let rng_after_req0 = disk.lock().unwrap().fault_rng_and_stats().0;
        assert!(partial.irq_level);
        assert!(!partial.dirty_pages.is_empty());
        assert_eq!(ram.as_slice()[0x4300], VIRTIO_BLK_S_OK);
        assert_eq!(&ram.as_slice()[0x4100..0x4300], &[0x42u8; 512]);

        // Restoring the writable backing fd lets retry drain request 1 with the
        // exact RNG state left by request 0 (no double-charged write latency).
        let _ = disk.lock().unwrap().swap_backing_file_for_test(orig_fd);
        let retry_out = blk
            .set_stalled(false, Some(&disk), 0, &mut ram)
            .expect("retry unstall after restoring backing fd");
        assert!(!blk.is_stalled());
        assert_eq!(retry_out.completed, 1);
        assert!(
            (100_000..=150_000).contains(&retry_out.delay_ns),
            "retry write latency out of range: {}",
            retry_out.delay_ns
        );
        assert_eq!(
            disk.lock().unwrap().stats().total_delay_ns,
            partial.delay_ns + retry_out.delay_ns
        );
        assert_ne!(disk.lock().unwrap().fault_rng_and_stats().0, rng_after_req0);
        assert_eq!(ram.as_slice()[0x4700], VIRTIO_BLK_S_OK);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
