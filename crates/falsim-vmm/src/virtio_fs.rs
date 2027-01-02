//! VirtIO-MMIO v2 `virtio-fs` device with DAX for the coverage region.
//!
//! Without source mounts, exposes a single read-write file (`cov`, inode `2`) in the root directory
//! (`/`, inode `1`) backed by the node's [`CoverageInfo`] RAM region. Mounting
//! the `falsim` tag with `mount -t virtiofs -o dax` maps the DAX shared-memory
//! window directly into guest userspace so probes, BUGGIFY sites, and sanitizer
//! coverage counters write straight to guest RAM with zero VM exits.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

use crate::memory::Mapping;
use crate::virtio_mmio::{
    INT_VRING, REG_CONFIG_BASE, REG_CONFIG_GENERATION, REG_DEVICE_FEATURES,
    REG_DEVICE_FEATURES_SEL, REG_DEVICE_ID, REG_DRIVER_FEATURES, REG_DRIVER_FEATURES_SEL,
    REG_INTERRUPT_ACK, REG_INTERRUPT_STATUS, REG_MAGIC, REG_QUEUE_DESC_HIGH, REG_QUEUE_DESC_LOW,
    REG_QUEUE_DEVICE_HIGH, REG_QUEUE_DEVICE_LOW, REG_QUEUE_DRIVER_HIGH, REG_QUEUE_DRIVER_LOW,
    REG_QUEUE_NOTIFY, REG_QUEUE_NUM, REG_QUEUE_NUM_MAX, REG_QUEUE_READY, REG_QUEUE_SEL,
    REG_SHM_BASE_HIGH, REG_SHM_BASE_LOW, REG_SHM_LEN_HIGH, REG_SHM_LEN_LOW, REG_SHM_SEL,
    REG_STATUS, REG_VENDOR_ID, REG_VERSION, VIRTIO_F_VERSION_1_HIGH, VIRTIO_MMIO_MAGIC,
    VIRTIO_MMIO_VERSION, VIRTIO_VENDOR_ID, VringState, push_used, read_avail_head, read_avail_idx,
    read_chain_readable, set_high, set_low, walk_chain, write_chain_prefix,
};

/// VirtIO device ID for `virtio-fs`.
const VIRTIO_ID_FS: u32 = 26;

/// Maximum queue depth advertised per virtqueue.
const QUEUE_NUM_MAX: u32 = 64;

/// Maximum readable bytes in a single FUSE request descriptor chain.
const MAX_FUSE_REQ_BYTES: usize = 64 * 1024 + 80;
/// Maximum descriptors processed per queue kick.
const MAX_KICK_REQS: usize = 256;
/// Maximum simultaneously open file handles.
const MAX_OPEN_FHS: usize = 1024;
/// Maximum active non-identity DAX remapping entries.
const MAX_DAX_MAPPINGS: usize = 64;

/// `VIRTIO_FS_SHMCAP_ID_CACHE` (DAX window region ID).
const SHM_ID_CACHE: u32 = 0;

const REG_CONFIG_LEN: u16 = 44; // tag[36] + num_request_queues(u32) + notify_buf_size(u32)

// FUSE protocol constants (`include/uapi/linux/fuse.h`).
const FUSE_KERNEL_VERSION: u32 = 7;
const FUSE_KERNEL_MINOR_VERSION: u32 = 41;
const FUSE_ROOT_ID: u64 = 1;
const FUSE_COV_ID: u64 = 2;

const FUSE_LOOKUP: u32 = 1;
const FUSE_FORGET: u32 = 2;
const FUSE_GETATTR: u32 = 3;
const FUSE_OPEN: u32 = 14;
const FUSE_STATFS: u32 = 17;
const FUSE_RELEASE: u32 = 18;
const FUSE_FLUSH: u32 = 25;
const FUSE_INIT: u32 = 26;
const FUSE_SETUPMAPPING: u32 = 48;
const FUSE_REMOVEMAPPING: u32 = 49;

const FUSE_IN_HEADER_LEN: usize = 40;
const FUSE_OUT_HEADER_LEN: usize = 16;

const S_IFDIR: u32 = 0o040000;
const S_IFREG: u32 = 0o100000;

const ENOENT: i32 = 2;
const EINVAL: i32 = 22;
const EMFILE: i32 = 24;
const ENOSPC: i32 = 28;
const ENOSYS: i32 = 38;
const EOPNOTSUPP: i32 = 95;

/// Filesystem tag advertised in `virtio_fs_config.tag`. It keeps the
/// project's old name, which the init of older recordings mounts.
pub const VIRTIO_FS_TAG: &[u8] = b"falsum";

/// Active non-identity DAX mapping covering `[moffset, moffset + len)` inside
/// the DAX window, backed by `[foffset, foffset + len)` of `/cov`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaxMapping {
    pub foffset: u64,
    pub len: u64,
}

/// Contiguous segment of the DAX window `[moffset, moffset + len)` mapped to
/// backing offset `foffset` in `/cov` (identity when `foffset == moffset`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DaxSegment {
    pub moffset: u64,
    pub len: u64,
    pub foffset: u64,
}

/// Contiguous DAX memslot segment partitioned at the control/counter boundary
/// (`COUNTERS_OFFSET`, rounded up to host page alignment `align`). Segments
/// with `dirty_log == false` back the write-only SanCov edge counter arena and
/// are mapped without dirty-page tracking (`flags = 0` on KVM, `RWX` on HVF).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DaxSlotSegment {
    pub moffset: u64,
    pub len: u64,
    pub foffset: u64,
    pub dirty_log: bool,
}

/// Outcome of handling a `VirtIO-MMIO` register write.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MmioWriteOutcome {
    /// Desired IRQ line level after this write, if it changed.
    pub irq_level: Option<bool>,
    /// Guest RAM 4 KiB page indices written by the host during this kick.
    pub dirty_pages: Vec<usize>,
}

// The first word of a legacy snapshot is the DAX base address. An impossible
// address prefixes the extended header only when source mounts are present.
#[derive(Debug, Clone)]
struct FsHeader {
    addr: u64,
    root: Option<falsim_store::Hash>,
}

impl Serialize for FsHeader {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self.root {
            Some(hash) => (u64::MAX, self.addr, hash).serialize(serializer),
            None => self.addr.serialize(serializer),
        }
    }
}

impl<'de> Deserialize<'de> for FsHeader {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct HeaderVisitor;
        impl<'de> serde::de::Visitor<'de> for HeaderVisitor {
            type Value = FsHeader;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a VirtioFS snapshot header")
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<Self::Value, A::Error> {
                let missing = || serde::de::Error::custom("truncated VirtioFS snapshot");
                let addr = seq.next_element()?.ok_or_else(missing)?;
                if addr != u64::MAX {
                    return Ok(FsHeader { addr, root: None });
                }
                Ok(FsHeader {
                    addr: seq.next_element()?.ok_or_else(missing)?,
                    root: Some(seq.next_element()?.ok_or_else(missing)?),
                })
            }
        }
        deserializer.deserialize_tuple(3, HeaderVisitor)
    }
}

/// VirtIO-MMIO v2 `virtio-fs` device exposing `/cov` via DAX.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VirtioFs {
    header: FsHeader,
    // Stamped before every cluster slice, including the first after restore.
    #[serde(skip)]
    pub(crate) slice_ns: u64,
    #[serde(skip)]
    sources: Option<std::sync::Arc<crate::source_fs::SourceConfig>>,
    cov_size: u64,
    device_features_sel: u32,
    driver_features: u64,
    driver_features_sel: u32,
    queue_sel: u32,
    queues: [VringState; 2],
    interrupt_status: u32,
    status: u32,
    shm_sel: u32,
    irq_asserted: bool,
    next_fh: u64,
    open_fhs: BTreeSet<u64>,
    dax_mappings: BTreeMap<u64, DaxMapping>,
}

pub(crate) struct FsAccess {
    dax_align: u64,
    now: crate::source_fs::Timestamp,
}

impl FsAccess {
    pub(crate) fn new(dax_align: u64, epoch: u64, now_ns: u64) -> Self {
        Self { dax_align, now: crate::source_fs::Timestamp::guest(epoch, now_ns) }
    }
}

impl VirtioFs {
    /// Creates a new `virtio-fs` device backed by the coverage region at
    /// `[cov_addr, cov_addr + cov_size)`.
    pub fn new(cov_addr: u64, cov_size: u64) -> Self {
        Self {
            header: FsHeader {
                addr: cov_addr,
                root: None,
            },
            sources: None,
            slice_ns: 0,
            cov_size,
            device_features_sel: 0,
            driver_features: 0,
            driver_features_sel: 0,
            queue_sel: 0,
            queues: [VringState::default(), VringState::default()],
            interrupt_status: 0,
            status: 0,
            shm_sel: 0,
            irq_asserted: false,
            next_fh: 1,
            open_fhs: BTreeSet::new(),
            dax_mappings: BTreeMap::new(),
        }
    }

    pub(crate) fn with_sources(mut self, config: &crate::Config) -> Self {
        self.header.root = config.sources.as_ref().map(|s| s.root);
        self.sources = config.sources.clone().map(std::sync::Arc::new);
        self
    }

    pub(crate) fn commit_inputs(&self) -> Result<()> {
        if let Some(fs) = &self.sources {
            fs.commit_inputs()?;
        }
        Ok(())
    }

    // A snapshot must never point into a device's private write buffer.
    pub(crate) fn snapshot(&self) -> Result<Self> {
        if let Some(fs) = &self.sources {
            fs.flush(self.header.root.as_ref().context("missing VirtioFS root")?)?;
        }
        let mut saved = self.clone();
        saved.sources = None;
        Ok(saved)
    }

    pub fn source_root(&self) -> Option<falsim_store::Hash> {
        self.header.root
    }

    pub(crate) fn restore_from(&mut self, saved: &Self) {
        // A saved device can select a root, but never a database path.
        // Drop cached SQLite layers so a rewound or fast-restarted VM re-reads
        // the latest shared input branch state instead of reusing stale
        // next_inode / next_blob counters across crash-restarts.
        let sources = self.sources.take();
        if let Some(fs) = &sources {
            fs.reset();
        }
        *self = saved.clone();
        self.sources = sources;
    }

    /// Returns true if the device's interrupt line should currently be asserted.
    pub fn irq_pending(&self) -> bool {
        self.interrupt_status != 0
    }

    /// Takes and clears `interrupt_status` for fast shared-page VirtIO IRQ delivery.
    pub fn take_interrupt_status(&mut self) -> u32 {
        std::mem::replace(&mut self.interrupt_status, 0)
    }

    /// Returns the guest physical base address of the DAX coverage window.
    pub fn cov_addr(&self) -> u64 {
        self.header.addr
    }

    /// Returns the byte length of the DAX coverage window.
    pub fn cov_size(&self) -> u64 {
        self.cov_size
    }

    /// Returns active non-identity DAX remappings keyed by `moffset`.
    pub fn dax_mappings(&self) -> &BTreeMap<u64, DaxMapping> {
        &self.dax_mappings
    }

    /// Validates all structural invariants of a deserialized `VirtioFs` device
    /// (shared across snapshot restore and `falsim gc`).
    pub fn validate(&self, min_align: u64) -> Result<()> {
        if min_align == 0 || !min_align.is_power_of_two() {
            bail!("invalid virtio-fs alignment {min_align}");
        }
        if self.cov_size == 0 {
            if self.header.addr != 0 || !self.dax_mappings.is_empty() {
                bail!("virtio-fs has non-empty cov_addr/dax_mappings with zero cov_size");
            }
            return Ok(());
        }
        if self.header.addr.checked_add(self.cov_size).is_none() {
            bail!("virtio-fs coverage region overflows u64");
        }
        if !self.cov_size.is_multiple_of(min_align) {
            bail!(
                "virtio-fs cov_size ({}) is not aligned to {min_align}",
                self.cov_size
            );
        }
        if self.open_fhs.len() > MAX_OPEN_FHS {
            bail!(
                "virtio-fs open_fhs count ({}) exceeds limit ({MAX_OPEN_FHS})",
                self.open_fhs.len()
            );
        }
        validate_dax_mappings(self.cov_size, &self.dax_mappings, min_align)
    }

    /// Validates that this snapshot matches the live coverage region geometry
    /// and satisfies all DAX mapping bounds and alignment checks.
    pub fn validate_against_region(
        &self,
        expected_addr: u64,
        expected_size: u64,
        min_align: u64,
    ) -> Result<()> {
        if self.header.addr != expected_addr || self.cov_size != expected_size {
            bail!(
                "virtio-fs coverage region mismatch: snapshot has {:#x}+{:#x}, live VM has {:#x}+{:#x}",
                self.header.addr,
                self.cov_size,
                expected_addr,
                expected_size
            );
        }
        self.validate(min_align)
    }

    /// Partitions the entire DAX window `[0, cov_size)` into contiguous
    /// non-overlapping [`DaxSegment`]s (combining identity gaps and active
    /// non-identity remappings).
    pub fn dax_segments(&self) -> Vec<DaxSegment> {
        dax_segments_for(self.cov_size, &self.dax_mappings)
    }

    /// Translates a guest physical address inside the DAX window to its
    /// canonical backing GPA in guest RAM. Addresses outside active
    /// non-identity remaps return unchanged.
    pub fn translate_dax_ipa(&self, ipa: u64) -> u64 {
        let Some(cov_end) = self.header.addr.checked_add(self.cov_size) else {
            return ipa;
        };
        if ipa < self.header.addr || ipa >= cov_end {
            return ipa;
        }
        let moff = ipa - self.header.addr;
        if let Some((&start, mapping)) = self.dax_mappings.range(..=moff).next_back()
            && moff < start + mapping.len
        {
            return self.header.addr + mapping.foffset + (moff - start);
        }
        ipa
    }

    fn reset_registers(&mut self) {
        self.device_features_sel = 0;
        self.driver_features = 0;
        self.driver_features_sel = 0;
        self.queue_sel = 0;
        self.queues[0].reset();
        self.queues[1].reset();
        self.interrupt_status = 0;
        self.status = 0;
        self.shm_sel = 0;
        self.next_fh = 1;
        self.open_fhs.clear();
        self.dax_mappings.clear();
    }

    /// Resets the device completely (used when restoring a snapshot that predates
    /// `virtio-fs`).
    pub fn reset(&mut self) {
        self.reset_registers();
        self.irq_asserted = false;
    }

    /// Reads `size` bytes (1, 2, 4, or 8) from MMIO register `offset`.
    pub fn read(&self, offset: u16, size: usize) -> u64 {
        if (REG_CONFIG_BASE..REG_CONFIG_BASE + REG_CONFIG_LEN).contains(&offset) {
            return self.read_config(offset - REG_CONFIG_BASE, size);
        }
        let val = match offset {
            REG_MAGIC => VIRTIO_MMIO_MAGIC,
            REG_VERSION => VIRTIO_MMIO_VERSION,
            REG_DEVICE_ID => VIRTIO_ID_FS,
            REG_VENDOR_ID => VIRTIO_VENDOR_ID,
            REG_DEVICE_FEATURES => match self.device_features_sel {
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
            REG_SHM_LEN_LOW => {
                if self.shm_sel == SHM_ID_CACHE {
                    self.cov_size as u32
                } else {
                    u32::MAX
                }
            }
            REG_SHM_LEN_HIGH => {
                if self.shm_sel == SHM_ID_CACHE {
                    (self.cov_size >> 32) as u32
                } else {
                    u32::MAX
                }
            }
            REG_SHM_BASE_LOW => {
                if self.shm_sel == SHM_ID_CACHE {
                    self.header.addr as u32
                } else {
                    u32::MAX
                }
            }
            REG_SHM_BASE_HIGH => {
                if self.shm_sel == SHM_ID_CACHE {
                    (self.header.addr >> 32) as u32
                } else {
                    u32::MAX
                }
            }
            REG_CONFIG_GENERATION => 0,
            _ => 0,
        };
        u64::from(val)
    }

    fn read_config(&self, off: u16, size: usize) -> u64 {
        let mut cfg = [0u8; REG_CONFIG_LEN as usize];
        cfg[..VIRTIO_FS_TAG.len()].copy_from_slice(VIRTIO_FS_TAG);
        // `num_request_queues` = 1 (queue 0 is hiprio, queue 1 is request).
        cfg[36..40].copy_from_slice(&1u32.to_le_bytes());
        let start = off as usize;
        let len = size.min(cfg.len().saturating_sub(start)).min(8);
        let mut buf = [0u8; 8];
        buf[..len].copy_from_slice(&cfg[start..start + len]);
        u64::from_le_bytes(buf)
    }

    /// Writes `val` to MMIO register `offset`, invoking `on_dax_change` before
    /// committing any DAX mapping table change so the hypervisor backend can
    /// apply stage-2 / memslot remaps atomically (or reject them cleanly with a
    /// FUSE error instead of crashing the VM).
    pub fn write_with_dax<F>(
        &mut self,
        offset: u16,
        val: u64,
        ram_base: u64,
        ram: &mut Mapping,
        dax_align: u64,
        on_dax_change: F,
    ) -> Result<MmioWriteOutcome>
    where
        F: FnMut(&BTreeMap<u64, DaxMapping>, &BTreeMap<u64, DaxMapping>) -> Result<()>,
    {
        self.write_at(offset, val, ram_base, ram, FsAccess::new(dax_align, 0, 0), on_dax_change)
    }

    pub(crate) fn write_at<F>(
        &mut self,
        offset: u16,
        val: u64,
        ram_base: u64,
        ram: &mut Mapping,
        access: FsAccess,
        mut on_dax_change: F,
    ) -> Result<MmioWriteOutcome>
    where
        F: FnMut(&BTreeMap<u64, DaxMapping>, &BTreeMap<u64, DaxMapping>) -> Result<()>,
    {
        let v = val as u32;
        let mut outcome = MmioWriteOutcome::default();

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
                set_high(&mut self.queues, self.queue_sel, |q| &mut q.desc_addr, v)
            }
            REG_QUEUE_DRIVER_LOW => {
                set_low(&mut self.queues, self.queue_sel, |q| &mut q.driver_addr, v)
            }
            REG_QUEUE_DRIVER_HIGH => {
                set_high(&mut self.queues, self.queue_sel, |q| &mut q.driver_addr, v)
            }
            REG_QUEUE_DEVICE_LOW => {
                set_low(&mut self.queues, self.queue_sel, |q| &mut q.device_addr, v)
            }
            REG_QUEUE_DEVICE_HIGH => {
                set_high(&mut self.queues, self.queue_sel, |q| &mut q.device_addr, v)
            }
            REG_SHM_SEL => self.shm_sel = v,
            REG_INTERRUPT_ACK => {
                self.interrupt_status &= !v;
            }
            REG_STATUS => {
                if v == 0 {
                    if !self.dax_mappings.is_empty() {
                        let empty = BTreeMap::new();
                        on_dax_change(&self.dax_mappings, &empty)?;
                    }
                    // Keep `irq_asserted` intact so the transition check below
                    // emits `Some(false)` when an IRQ was active before reset.
                    self.reset_registers();
                } else {
                    self.status = v;
                }
            }
            REG_QUEUE_NOTIFY => {
                let qidx = v as usize;
                if qidx < self.queues.len() {
                    self.process_queue(
                        qidx,
                        ram_base,
                        ram,
                        access,
                        &mut on_dax_change,
                        &mut outcome,
                    )?;
                }
            }
            _ => {}
        }

        let want_irq = self.interrupt_status != 0;
        if want_irq != self.irq_asserted {
            self.irq_asserted = want_irq;
            outcome.irq_level = Some(want_irq);
        }
        Ok(outcome)
    }

    /// Writes `val` to MMIO register `offset` using 4 KiB DAX alignment and a
    /// no-op backend handler (primarily for unit tests).
    pub fn write(
        &mut self,
        offset: u16,
        val: u64,
        ram_base: u64,
        ram: &mut Mapping,
    ) -> Result<MmioWriteOutcome> {
        self.write_with_dax(offset, val, ram_base, ram, 4096, |_, _| Ok(()))
    }

    fn process_queue<F>(
        &mut self,
        qidx: usize,
        ram_base: u64,
        ram: &mut Mapping,
        access: FsAccess,
        on_dax_change: &mut F,
        outcome: &mut MmioWriteOutcome,
    ) -> Result<()>
    where
        F: FnMut(&BTreeMap<u64, DaxMapping>, &BTreeMap<u64, DaxMapping>) -> Result<()>,
    {
        if !self.queues[qidx].is_valid(QUEUE_NUM_MAX) {
            return Ok(());
        }

        let avail_idx = read_avail_idx(&self.queues[qidx], QUEUE_NUM_MAX, ram_base, ram)?;
        let mut produced = false;
        let mut processed = 0usize;

        while self.queues[qidx].next_avail != avail_idx && processed < MAX_KICK_REQS {
            let head = read_avail_head(
                &self.queues[qidx],
                QUEUE_NUM_MAX,
                self.queues[qidx].next_avail,
                ram_base,
                ram,
            )?;
            let chain = walk_chain(&self.queues[qidx], QUEUE_NUM_MAX, head, ram_base, ram)?;
            let req_bytes = read_chain_readable(&chain, MAX_FUSE_REQ_BYTES, ram_base, ram)?;

            let response = match (&self.sources, &mut self.header.root) {
                (Some(fs), Some(root)) => fs.request_at(root, &req_bytes, access.now, self.slice_ns)?,
                (None, None) => None,
                _ => bail!("VirtioFS source tree is detached"),
            };
            let reply =
                response.unwrap_or_else(|| self.handle_fuse(&req_bytes, access.dax_align, on_dax_change));
            let written =
                write_chain_prefix(&chain, &reply, ram_base, ram, &mut outcome.dirty_pages)?;

            self.queues[qidx].next_avail = self.queues[qidx].next_avail.wrapping_add(1);
            push_used(
                &mut self.queues[qidx],
                QUEUE_NUM_MAX,
                head,
                written as u32,
                ram_base,
                ram,
                &mut outcome.dirty_pages,
            )?;
            produced = true;
            processed += 1;
        }

        if produced {
            self.interrupt_status |= INT_VRING;
        }
        Ok(())
    }

    fn handle_fuse<F>(&mut self, req: &[u8], dax_align: u64, on_dax_change: &mut F) -> Vec<u8>
    where
        F: FnMut(&BTreeMap<u64, DaxMapping>, &BTreeMap<u64, DaxMapping>) -> Result<()>,
    {
        if req.len() < FUSE_IN_HEADER_LEN {
            return fuse_error(0, -EINVAL);
        }
        let opcode = le_u32(&req[4..8]);
        let unique = le_u64(&req[8..16]);
        let nodeid = le_u64(&req[16..24]);
        let body = &req[FUSE_IN_HEADER_LEN..];

        match opcode {
            FUSE_FORGET => Vec::new(),
            FUSE_INIT => {
                if body.len() < 16 {
                    return fuse_error(unique, -EINVAL);
                }
                let major = le_u32(&body[0..4]);
                let minor = le_u32(&body[4..8]);
                if major != FUSE_KERNEL_VERSION {
                    return fuse_error(unique, -EINVAL);
                }
                let mut out = [0u8; 64];
                out[0..4].copy_from_slice(&FUSE_KERNEL_VERSION.to_le_bytes());
                out[4..8].copy_from_slice(&minor.min(FUSE_KERNEL_MINOR_VERSION).to_le_bytes());
                if self.sources.is_some() {
                    // FUSE_INIT_EXT and FUSE_HAS_INODE_DAX. Only cov is DAX.
                    if body.len() < 20 || le_u32(&body[16..]) & 2 == 0 {
                        return fuse_error(unique, -EINVAL);
                    }
                    out[12..16].copy_from_slice(&(1u32 << 30).to_le_bytes());
                    out[32..36].copy_from_slice(&2u32.to_le_bytes());
                }
                // `max_readahead` = 0, `flags` = 0 (keep POSIX locks local in VFS).
                out[20..24].copy_from_slice(&65536u32.to_le_bytes()); // `max_write`
                out[24..28].copy_from_slice(&1u32.to_le_bytes()); // `time_gran`
                fuse_ok(unique, &out)
            }
            FUSE_GETATTR => {
                let Some(attr) = self.attr_for(nodeid) else {
                    return fuse_error(unique, -ENOENT);
                };
                // `fuse_attr_out`: attr_valid(8), attr_valid_nsec(4), dummy(4), attr(88).
                let mut out = [0u8; 16 + 88];
                out[0..8].copy_from_slice(&u64::MAX.to_le_bytes());
                out[16..16 + 88].copy_from_slice(&attr);
                fuse_ok(unique, &out)
            }
            FUSE_LOOKUP => {
                if nodeid != FUSE_ROOT_ID {
                    return fuse_error(unique, -ENOENT);
                }
                let name = body.split(|&b| b == 0).next().unwrap_or(&[]);
                if name != b"cov" {
                    return fuse_error(unique, -ENOENT);
                }
                let Some(attr) = self.attr_for(FUSE_COV_ID) else {
                    return fuse_error(unique, -ENOENT);
                };
                // `fuse_entry_out`: nodeid(8), generation(8), entry_valid(8), attr_valid(8),
                // entry_valid_nsec(4), attr_valid_nsec(4), attr(88).
                let mut out = [0u8; 40 + 88];
                out[0..8].copy_from_slice(&FUSE_COV_ID.to_le_bytes());
                out[8..16].copy_from_slice(&1u64.to_le_bytes());
                out[16..24].copy_from_slice(&u64::MAX.to_le_bytes());
                out[24..32].copy_from_slice(&u64::MAX.to_le_bytes());
                out[40..40 + 88].copy_from_slice(&attr);
                fuse_ok(unique, &out)
            }
            FUSE_OPEN => {
                if nodeid != FUSE_COV_ID {
                    return fuse_error(unique, -ENOENT);
                }
                if self.open_fhs.len() >= MAX_OPEN_FHS {
                    return fuse_error(unique, -EMFILE);
                }
                let fh = self.next_fh;
                self.next_fh = self.next_fh.wrapping_add(1).max(1);
                self.open_fhs.insert(fh);
                let mut out = [0u8; 16];
                out[0..8].copy_from_slice(&fh.to_le_bytes());
                fuse_ok(unique, &out)
            }
            FUSE_FLUSH => fuse_ok(unique, &[]),
            FUSE_RELEASE => {
                if body.len() >= 8 {
                    let fh = le_u64(&body[0..8]);
                    self.open_fhs.remove(&fh);
                }
                fuse_ok(unique, &[])
            }
            FUSE_STATFS => {
                let mut out = [0u8; 80];
                let blocks = self.cov_size / 4096;
                out[0..8].copy_from_slice(&blocks.to_le_bytes()); // blocks
                out[24..32].copy_from_slice(&2u64.to_le_bytes()); // files
                out[40..44].copy_from_slice(&4096u32.to_le_bytes()); // bsize
                out[44..48].copy_from_slice(&255u32.to_le_bytes()); // namelen
                out[48..52].copy_from_slice(&4096u32.to_le_bytes()); // frsize
                fuse_ok(unique, &out)
            }
            FUSE_SETUPMAPPING => {
                if nodeid != FUSE_COV_ID || body.len() < 40 {
                    return fuse_error(unique, -EINVAL);
                }
                let foffset = le_u64(&body[8..16]);
                let len = le_u64(&body[16..24]);
                let moffset = le_u64(&body[32..40]);
                let align = dax_align.max(4096);
                if len == 0
                    || !foffset.is_multiple_of(align)
                    || !moffset.is_multiple_of(align)
                    || !len.is_multiple_of(align)
                    || foffset.checked_add(len).is_none_or(|end| end > self.cov_size)
                    || moffset.checked_add(len).is_none_or(|end| end > self.cov_size)
                {
                    return fuse_error(unique, -EINVAL);
                }

                let mut staged = self.dax_mappings.clone();
                clear_dax_range(&mut staged, moffset, len);
                if foffset != moffset {
                    staged.insert(moffset, DaxMapping { foffset, len });
                }
                if staged.len() > MAX_DAX_MAPPINGS {
                    return fuse_error(unique, -ENOSPC);
                }
                if staged != self.dax_mappings {
                    if on_dax_change(&self.dax_mappings, &staged).is_err() {
                        return fuse_error(unique, -EOPNOTSUPP);
                    }
                    self.dax_mappings = staged;
                }
                fuse_ok(unique, &[])
            }
            FUSE_REMOVEMAPPING => {
                if body.len() < 4 {
                    return fuse_error(unique, -EINVAL);
                }
                let count = le_u32(&body[0..4]) as usize;
                let Some(needed) = count.checked_mul(16).and_then(|n| n.checked_add(4)) else {
                    return fuse_error(unique, -EINVAL);
                };
                if count > MAX_DAX_MAPPINGS || body.len() < needed {
                    return fuse_error(unique, -EINVAL);
                }
                let align = dax_align.max(4096);
                let mut staged = self.dax_mappings.clone();
                for i in 0..count {
                    let off = 4 + i * 16;
                    let moffset = le_u64(&body[off..off + 8]);
                    let len = le_u64(&body[off + 8..off + 16]);
                    if len == 0
                        || !moffset.is_multiple_of(align)
                        || !len.is_multiple_of(align)
                        || moffset.checked_add(len).is_none_or(|end| end > self.cov_size)
                    {
                        return fuse_error(unique, -EINVAL);
                    }
                    clear_dax_range(&mut staged, moffset, len);
                }
                if staged != self.dax_mappings {
                    if on_dax_change(&self.dax_mappings, &staged).is_err() {
                        return fuse_error(unique, -EOPNOTSUPP);
                    }
                    self.dax_mappings = staged;
                }
                fuse_ok(unique, &[])
            }
            _ => fuse_error(unique, -ENOSYS),
        }
    }

    fn attr_for(&self, nodeid: u64) -> Option<[u8; 88]> {
        let mut attr = [0u8; 88];
        attr[0..8].copy_from_slice(&nodeid.to_le_bytes()); // ino
        match nodeid {
            FUSE_ROOT_ID => {
                attr[60..64].copy_from_slice(&(S_IFDIR | 0o755).to_le_bytes()); // mode
                attr[64..68].copy_from_slice(&2u32.to_le_bytes()); // nlink
                attr[80..84].copy_from_slice(&4096u32.to_le_bytes()); // blksize
                Some(attr)
            }
            FUSE_COV_ID => {
                if self.sources.is_some() {
                    attr[84] = 2;
                } // FUSE_ATTR_DAX
                attr[8..16].copy_from_slice(&self.cov_size.to_le_bytes()); // size
                attr[16..24].copy_from_slice(&(self.cov_size / 512).to_le_bytes()); // blocks
                attr[60..64].copy_from_slice(&(S_IFREG | 0o666).to_le_bytes()); // mode
                attr[64..68].copy_from_slice(&1u32.to_le_bytes()); // nlink
                attr[80..84].copy_from_slice(&4096u32.to_le_bytes()); // blksize
                Some(attr)
            }
            _ => None,
        }
    }
}

/// Removes or splits any non-identity mappings overlapping `[start, start + len)`.
fn clear_dax_range(mappings: &mut BTreeMap<u64, DaxMapping>, start: u64, len: u64) {
    let end = start + len;
    let overlapping: Vec<(u64, DaxMapping)> = mappings
        .iter()
        .filter(|&(&m_start, m)| m_start < end && m_start + m.len > start)
        .map(|(&k, &v)| (k, v))
        .collect();
    for (m_start, m) in overlapping {
        mappings.remove(&m_start);
        let m_end = m_start + m.len;
        if m_start < start {
            mappings.insert(
                m_start,
                DaxMapping {
                    foffset: m.foffset,
                    len: start - m_start,
                },
            );
        }
        if m_end > end {
            let delta = end - m_start;
            mappings.insert(
                end,
                DaxMapping {
                    foffset: m.foffset + delta,
                    len: m_end - end,
                },
            );
        }
    }
}

/// Validates a DAX mapping table against `cov_size` and `min_align` (bounds,
/// non-zero length, alignment, non-overlap, and maximum entry count).
pub fn validate_dax_mappings(
    cov_size: u64,
    mappings: &BTreeMap<u64, DaxMapping>,
    min_align: u64,
) -> Result<()> {
    if min_align == 0 || !min_align.is_power_of_two() {
        bail!("invalid DAX alignment {min_align}");
    }
    if mappings.len() > MAX_DAX_MAPPINGS {
        bail!(
            "virtio-fs DAX mapping count ({}) exceeds limit ({MAX_DAX_MAPPINGS})",
            mappings.len()
        );
    }
    let mut prev_end = 0u64;
    for (&moffset, &m) in mappings {
        if m.len == 0 {
            bail!("virtio-fs DAX mapping at moffset={moffset:#x} has zero length");
        }
        if !moffset.is_multiple_of(min_align)
            || !m.foffset.is_multiple_of(min_align)
            || !m.len.is_multiple_of(min_align)
        {
            bail!(
                "virtio-fs DAX mapping (moffset={moffset:#x}, foffset={:#x}, len={:#x}) \
                 is not aligned to {min_align:#x}",
                m.foffset,
                m.len
            );
        }
        let Some(m_end) = moffset.checked_add(m.len) else {
            bail!("virtio-fs DAX mapping moffset+len overflow");
        };
        let Some(f_end) = m.foffset.checked_add(m.len) else {
            bail!("virtio-fs DAX mapping foffset+len overflow");
        };
        if m_end > cov_size || f_end > cov_size {
            bail!(
                "virtio-fs DAX mapping (moffset={moffset:#x}, foffset={:#x}, len={:#x}) \
                 exceeds coverage window ({cov_size:#x})",
                m.foffset,
                m.len
            );
        }
        if moffset < prev_end {
            bail!(
                "virtio-fs DAX mapping at moffset={moffset:#x} overlaps previous end {prev_end:#x}"
            );
        }
        prev_end = m_end;
    }
    Ok(())
}

/// Maximum number of [`DaxSlotSegment`]s [`dax_slot_segments_for`] can emit:
/// at most `2 * MAX_DAX_MAPPINGS + 1` base segments, plus at most one split
/// per non-identity mapping and one across the identity gap.
pub const MAX_DAX_SLOT_SEGMENTS: usize = 3 * MAX_DAX_MAPPINGS + 2;

/// Partitions `[0, cov_size)` into contiguous [`DaxSegment`]s from a map of
/// active non-identity remappings. Callers must validate `mappings` with
/// [`validate_dax_mappings`] first.
pub fn dax_segments_for(cov_size: u64, mappings: &BTreeMap<u64, DaxMapping>) -> Vec<DaxSegment> {
    let mut segs = Vec::new();
    let mut cursor = 0u64;
    for (&moffset, &m) in mappings {
        if moffset > cursor {
            segs.push(DaxSegment {
                moffset: cursor,
                len: moffset - cursor,
                foffset: cursor,
            });
        }
        segs.push(DaxSegment {
            moffset,
            len: m.len,
            foffset: m.foffset,
        });
        cursor = moffset.saturating_add(m.len);
    }
    if cursor < cov_size {
        segs.push(DaxSegment {
            moffset: cursor,
            len: cov_size - cursor,
            foffset: cursor,
        });
    }
    segs
}

/// Partitions `[0, cov_size)` into contiguous [`DaxSlotSegment`]s split at the
/// control/counter boundary (`COUNTERS_OFFSET`, rounded up to `align`) in
/// backing `foffset` space so the write-only SanCov counter arena stays out of
/// hypervisor dirty-page tracking on KVM and HVF.
pub fn dax_slot_segments_for(
    cov_size: u64,
    mappings: &BTreeMap<u64, DaxMapping>,
    align: u64,
) -> Vec<DaxSlotSegment> {
    let split = (crate::coverage::COUNTERS_OFFSET as u64).next_multiple_of(align.max(1));
    let base = dax_segments_for(cov_size, mappings);
    let mut out = Vec::with_capacity(base.len() + 2);
    for seg in base {
        let f_end = seg.foffset.saturating_add(seg.len);
        if f_end <= split {
            out.push(DaxSlotSegment {
                moffset: seg.moffset,
                len: seg.len,
                foffset: seg.foffset,
                dirty_log: true,
            });
        } else if seg.foffset >= split {
            out.push(DaxSlotSegment {
                moffset: seg.moffset,
                len: seg.len,
                foffset: seg.foffset,
                dirty_log: false,
            });
        } else {
            let ctrl_len = split - seg.foffset;
            out.push(DaxSlotSegment {
                moffset: seg.moffset,
                len: ctrl_len,
                foffset: seg.foffset,
                dirty_log: true,
            });
            out.push(DaxSlotSegment {
                moffset: seg.moffset + ctrl_len,
                len: seg.len - ctrl_len,
                foffset: split,
                dirty_log: false,
            });
        }
    }
    out
}

pub(crate) fn fuse_ok(unique: u64, payload: &[u8]) -> Vec<u8> {
    let total = FUSE_OUT_HEADER_LEN + payload.len();
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&(total as u32).to_le_bytes());
    out.extend_from_slice(&0i32.to_le_bytes());
    out.extend_from_slice(&unique.to_le_bytes());
    out.extend_from_slice(payload);
    out
}

pub(crate) fn fuse_error(unique: u64, err: i32) -> Vec<u8> {
    let mut out = Vec::with_capacity(FUSE_OUT_HEADER_LEN);
    out.extend_from_slice(&(FUSE_OUT_HEADER_LEN as u32).to_le_bytes());
    out.extend_from_slice(&err.to_le_bytes());
    out.extend_from_slice(&unique.to_le_bytes());
    out
}

pub(crate) fn le_u32(bytes: &[u8]) -> u32 {
    u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
}

pub(crate) fn le_u64(bytes: &[u8]) -> u64 {
    u64::from_le_bytes([
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::virtio_mmio::{VRING_DESC_F_NEXT, VRING_DESC_F_WRITE};

    const RAM_BASE: u64 = 0x4000_0000;
    const COV_ADDR: u64 = 0x4fc0_0000;
    const COV_SIZE: u64 = 4 << 20;

    #[test]
    fn source_snapshot_extends_legacy_header_without_recording_host_paths() {
        let mut device = VirtioFs::new(COV_ADDR, COV_SIZE);
        let legacy = bincode::serialize(&device).unwrap();
        assert_eq!(&legacy[..8], &COV_ADDR.to_le_bytes());
        assert_eq!(&legacy[8..16], &COV_SIZE.to_le_bytes());
        let restored: VirtioFs = bincode::deserialize(&legacy).unwrap();
        assert_eq!(bincode::serialize(&restored).unwrap(), legacy);
        let root = [73; 32];
        device.header.root = Some(root);
        device.sources = Some(std::sync::Arc::new(crate::source_fs::SourceConfig::recorded(
            "/private/recording/falsim.sqlite".into(), root,
        )));
        let saved = bincode::serialize(&device).unwrap();
        assert_eq!(saved.len(), legacy.len() + 40);
        assert_eq!(&saved[48..], &legacy[8..]);
        let restored: VirtioFs = bincode::deserialize(&saved).unwrap();
        assert_eq!(restored.source_root(), Some(root));
        assert!(restored.sources.is_none());
        for end in 0..48 {
            assert!(bincode::deserialize::<VirtioFs>(&saved[..end]).is_err());
        }
    }

    fn write_bytes(ram: &mut Mapping, gpa: u64, data: &[u8]) {
        let off = (gpa - RAM_BASE) as usize;
        ram.as_mut_slice()[off..off + data.len()].copy_from_slice(data);
    }

    fn read_bytes(ram: &Mapping, gpa: u64, len: usize) -> Vec<u8> {
        let off = (gpa - RAM_BASE) as usize;
        ram.as_slice()[off..off + len].to_vec()
    }

    #[derive(Clone, Copy)]
    struct TestQueue {
        desc: u64,
        avail: u64,
        used: u64,
    }

    fn setup_queue(vfs: &mut VirtioFs, ram: &mut Mapping, qsel: u32, q: TestQueue) {
        vfs.write(REG_QUEUE_SEL, u64::from(qsel), RAM_BASE, ram).unwrap();
        vfs.write(REG_QUEUE_NUM, 16, RAM_BASE, ram).unwrap();
        vfs.write(REG_QUEUE_DESC_LOW, q.desc & 0xffff_ffff, RAM_BASE, ram).unwrap();
        vfs.write(REG_QUEUE_DESC_HIGH, q.desc >> 32, RAM_BASE, ram).unwrap();
        vfs.write(REG_QUEUE_DRIVER_LOW, q.avail & 0xffff_ffff, RAM_BASE, ram).unwrap();
        vfs.write(REG_QUEUE_DRIVER_HIGH, q.avail >> 32, RAM_BASE, ram).unwrap();
        vfs.write(REG_QUEUE_DEVICE_LOW, q.used & 0xffff_ffff, RAM_BASE, ram).unwrap();
        vfs.write(REG_QUEUE_DEVICE_HIGH, q.used >> 32, RAM_BASE, ram).unwrap();
        vfs.write(REG_QUEUE_READY, 1, RAM_BASE, ram).unwrap();
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "test helper mirrors FUSE request header and DAX callback parameters"
    )]
    fn submit_fuse_with_dax<F>(
        vfs: &mut VirtioFs,
        ram: &mut Mapping,
        q: TestQueue,
        slot: u16,
        opcode: u32,
        nodeid: u64,
        body: &[u8],
        on_dax: F,
    ) -> (i32, Vec<u8>, MmioWriteOutcome)
    where
        F: FnMut(&BTreeMap<u64, DaxMapping>, &BTreeMap<u64, DaxMapping>) -> Result<()>,
    {
        let req_gpa = RAM_BASE + 0x10_0000;
        let resp_gpa = RAM_BASE + 0x11_0000;
        let req_len = FUSE_IN_HEADER_LEN + body.len();
        let mut req = vec![0u8; req_len];
        req[0..4].copy_from_slice(&(req_len as u32).to_le_bytes());
        req[4..8].copy_from_slice(&opcode.to_le_bytes());
        req[8..16].copy_from_slice(&u64::from(slot + 1).to_le_bytes());
        req[16..24].copy_from_slice(&nodeid.to_le_bytes());
        req[FUSE_IN_HEADER_LEN..].copy_from_slice(body);
        write_bytes(ram, req_gpa, &req);
        write_bytes(ram, resp_gpa, &[0u8; 256]);

        let mut d0 = [0u8; 16];
        d0[0..8].copy_from_slice(&req_gpa.to_le_bytes());
        d0[8..12].copy_from_slice(&(req.len() as u32).to_le_bytes());
        d0[12..14].copy_from_slice(&VRING_DESC_F_NEXT.to_le_bytes());
        d0[14..16].copy_from_slice(&1u16.to_le_bytes());
        write_bytes(ram, q.desc, &d0);

        let mut d1 = [0u8; 16];
        d1[0..8].copy_from_slice(&resp_gpa.to_le_bytes());
        d1[8..12].copy_from_slice(&256u32.to_le_bytes());
        d1[12..14].copy_from_slice(&VRING_DESC_F_WRITE.to_le_bytes());
        write_bytes(ram, q.desc + 16, &d1);

        write_bytes(ram, q.avail + 4 + u64::from(slot % 16) * 2, &0u16.to_le_bytes());
        write_bytes(ram, q.avail + 2, &(slot + 1).to_le_bytes());

        let outcome = vfs
            .write_with_dax(REG_QUEUE_NOTIFY, 1, RAM_BASE, ram, 4096, on_dax)
            .unwrap();
        let used_idx = u16::from_le_bytes(read_bytes(ram, q.used + 2, 2).try_into().unwrap());
        assert_eq!(used_idx, slot + 1);

        let hdr = read_bytes(ram, resp_gpa, FUSE_OUT_HEADER_LEN);
        let total = u32::from_le_bytes(hdr[0..4].try_into().unwrap()) as usize;
        let err = i32::from_le_bytes(hdr[4..8].try_into().unwrap());
        let payload =
            read_bytes(ram, resp_gpa + FUSE_OUT_HEADER_LEN as u64, total - FUSE_OUT_HEADER_LEN);
        (err, payload, outcome)
    }

    fn submit_fuse(
        vfs: &mut VirtioFs,
        ram: &mut Mapping,
        q: TestQueue,
        slot: u16,
        opcode: u32,
        nodeid: u64,
        body: &[u8],
    ) -> (i32, Vec<u8>, MmioWriteOutcome) {
        submit_fuse_with_dax(vfs, ram, q, slot, opcode, nodeid, body, |_, _| Ok(()))
    }

    #[test]
    fn virtio_fs_shm_and_fuse_dax_lifecycle() {
        let mut ram = Mapping::anonymous(16 << 20).unwrap();
        let mut vfs = VirtioFs::new(COV_ADDR, COV_SIZE);

        assert_eq!(vfs.read(REG_MAGIC, 4), u64::from(VIRTIO_MMIO_MAGIC));
        assert_eq!(vfs.read(REG_VERSION, 4), 2);
        assert_eq!(vfs.read(REG_DEVICE_ID, 4), u64::from(VIRTIO_ID_FS));
        assert_eq!(vfs.read(REG_CONFIG_BASE, 4), u64::from(u32::from_le_bytes(*b"fals")));

        vfs.write(REG_SHM_SEL, 0, RAM_BASE, &mut ram).unwrap();
        let shm_len = vfs.read(REG_SHM_LEN_LOW, 4) | (vfs.read(REG_SHM_LEN_HIGH, 4) << 32);
        let shm_base = vfs.read(REG_SHM_BASE_LOW, 4) | (vfs.read(REG_SHM_BASE_HIGH, 4) << 32);
        assert_eq!(shm_len, COV_SIZE);
        assert_eq!(shm_base, COV_ADDR);

        vfs.write(REG_SHM_SEL, 1, RAM_BASE, &mut ram).unwrap();
        assert_eq!(vfs.read(REG_SHM_LEN_LOW, 4), u64::from(u32::MAX));

        let q = TestQueue {
            desc: RAM_BASE + 0x1_0000,
            avail: RAM_BASE + 0x2_0000,
            used: RAM_BASE + 0x3_0000,
        };
        setup_queue(&mut vfs, &mut ram, 1, q);

        let mut init_body = [0u8; 16];
        init_body[0..4].copy_from_slice(&FUSE_KERNEL_VERSION.to_le_bytes());
        init_body[4..8].copy_from_slice(&41u32.to_le_bytes());
        let (err, _, out) = submit_fuse(&mut vfs, &mut ram, q, 0, FUSE_INIT, 0, &init_body);
        assert_eq!(err, 0);
        assert_eq!(out.irq_level, Some(true));
        vfs.write(REG_INTERRUPT_ACK, INT_VRING as u64, RAM_BASE, &mut ram).unwrap();

        let (err, _, _) = submit_fuse(&mut vfs, &mut ram, q, 1, FUSE_LOOKUP, FUSE_ROOT_ID, b"nope\0");
        assert_eq!(err, -ENOENT);

        let (err, entry, _) = submit_fuse(&mut vfs, &mut ram, q, 2, FUSE_LOOKUP, FUSE_ROOT_ID, b"cov\0");
        assert_eq!(err, 0);
        let nodeid = u64::from_le_bytes(entry[0..8].try_into().unwrap());
        assert_eq!(nodeid, FUSE_COV_ID);

        let (err, open_out, _) = submit_fuse(&mut vfs, &mut ram, q, 3, FUSE_OPEN, FUSE_COV_ID, &[0u8; 8]);
        assert_eq!(err, 0);
        let fh = u64::from_le_bytes(open_out[0..8].try_into().unwrap());

        let mut map_in = [0u8; 40];
        map_in[0..8].copy_from_slice(&fh.to_le_bytes());
        map_in[8..16].copy_from_slice(&0u64.to_le_bytes());
        map_in[16..24].copy_from_slice(&(2u64 << 20).to_le_bytes());
        map_in[32..40].copy_from_slice(&0u64.to_le_bytes());
        let (err, _, _) = submit_fuse(&mut vfs, &mut ram, q, 4, FUSE_SETUPMAPPING, FUSE_COV_ID, &map_in);
        assert_eq!(err, 0);
        assert!(vfs.dax_mappings().is_empty());

        // Non-identity DAX mapping records the remap and translates IPAs to backing offsets.
        map_in[8..16].copy_from_slice(&(2u64 << 20).to_le_bytes());
        map_in[32..40].copy_from_slice(&0u64.to_le_bytes());
        let mut applied = 0usize;
        let (err, _, _) = submit_fuse_with_dax(
            &mut vfs,
            &mut ram,
            q,
            5,
            FUSE_SETUPMAPPING,
            FUSE_COV_ID,
            &map_in,
            |_, m| {
                applied = m.len();
                Ok(())
            },
        );
        assert_eq!(err, 0);
        assert_eq!(applied, 1);
        assert_eq!(vfs.dax_mappings().len(), 1);
        assert_eq!(vfs.translate_dax_ipa(COV_ADDR + 0x1000), COV_ADDR + (2 << 20) + 0x1000);

        // Backend failure returns -EOPNOTSUPP without mutating dax_mappings or crashing.
        map_in[8..16].copy_from_slice(&0u64.to_le_bytes());
        map_in[32..40].copy_from_slice(&(2u64 << 20).to_le_bytes());
        let (err, _, _) = submit_fuse_with_dax(
            &mut vfs,
            &mut ram,
            q,
            6,
            FUSE_SETUPMAPPING,
            FUSE_COV_ID,
            &map_in,
            |_, _| anyhow::bail!("backend rejected remap"),
        );
        assert_eq!(err, -EOPNOTSUPP);
        assert_eq!(vfs.dax_mappings().len(), 1);

        // FUSE_REMOVEMAPPING tears down the active non-identity mapping.
        let mut unmap_in = [0u8; 4 + 16];
        unmap_in[0..4].copy_from_slice(&1u32.to_le_bytes());
        unmap_in[4..12].copy_from_slice(&0u64.to_le_bytes());
        unmap_in[12..20].copy_from_slice(&(2u64 << 20).to_le_bytes());
        let (err, _, _) = submit_fuse(&mut vfs, &mut ram, q, 7, FUSE_REMOVEMAPPING, FUSE_COV_ID, &unmap_in);
        assert_eq!(err, 0);
        assert!(vfs.dax_mappings().is_empty());
        assert_eq!(vfs.translate_dax_ipa(COV_ADDR + 0x1000), COV_ADDR + 0x1000);

        // Out-of-bounds fails with -EINVAL.
        map_in[16..24].copy_from_slice(&(8u64 << 20).to_le_bytes());
        let (err, _, _) = submit_fuse(&mut vfs, &mut ram, q, 8, FUSE_SETUPMAPPING, FUSE_COV_ID, &map_in);
        assert_eq!(err, -EINVAL);
    }

    #[test]
    fn reset_deasserts_active_irq_and_rejects_unaligned_or_zero_dax_mapping() {
        const RAM_BASE: u64 = 0x4000_0000;
        const COV_ADDR: u64 = RAM_BASE + 0x20_0000;
        const COV_SIZE: u64 = 4 << 20;

        let mut ram = Mapping::anonymous(8 << 20).unwrap();
        let mut vfs = VirtioFs::new(COV_ADDR, COV_SIZE);
        let q = TestQueue {
            desc: RAM_BASE + 0x1_0000,
            avail: RAM_BASE + 0x2_0000,
            used: RAM_BASE + 0x3_0000,
        };
        setup_queue(&mut vfs, &mut ram, 1, q);

        // Zero-length or unaligned FUSE_SETUPMAPPING must fail with -EINVAL.
        let mut map_in = [0u8; 40];
        map_in[8..16].copy_from_slice(&0u64.to_le_bytes());
        map_in[16..24].copy_from_slice(&0u64.to_le_bytes()); // len = 0
        map_in[32..40].copy_from_slice(&0u64.to_le_bytes());
        let (err, _, out) = submit_fuse(&mut vfs, &mut ram, q, 0, FUSE_SETUPMAPPING, FUSE_COV_ID, &map_in);
        assert_eq!(err, -EINVAL, "zero-length FUSE_SETUPMAPPING must be rejected");
        assert_eq!(out.irq_level, Some(true));

        // Unaligned offset (0x100) must also fail with -EINVAL.
        map_in[8..16].copy_from_slice(&0x100u64.to_le_bytes());
        map_in[16..24].copy_from_slice(&4096u64.to_le_bytes());
        let (err, _, _) = submit_fuse(&mut vfs, &mut ram, q, 1, FUSE_SETUPMAPPING, FUSE_COV_ID, &map_in);
        assert_eq!(err, -EINVAL, "unaligned FUSE_SETUPMAPPING must be rejected");

        // Now reset while IRQ is still asserted: must emit Some(false) to deassert the line!
        let reset_out = vfs.write(REG_STATUS, 0, RAM_BASE, &mut ram).unwrap();
        assert_eq!(
            reset_out.irq_level,
            Some(false),
            "device reset while IRQ is asserted must emit Some(false)"
        );
    }

    #[test]
    fn validate_rejects_malformed_snapshot_dax_mappings_and_region_mismatch() {
        const COV_ADDR: u64 = 0x4fc0_0000;
        const COV_SIZE: u64 = 4 << 20;

        let mut vfs = VirtioFs::new(COV_ADDR, COV_SIZE);
        assert!(vfs.validate(16384).is_ok());
        assert!(vfs.validate_against_region(COV_ADDR, COV_SIZE, 16384).is_ok());
        assert!(vfs.validate_against_region(COV_ADDR + 0x1000, COV_SIZE, 16384).is_err());

        // Out-of-bounds foffset (would construct host_src past dev.ram).
        vfs.dax_mappings.insert(
            0,
            DaxMapping {
                foffset: COV_SIZE,
                len: 16384,
            },
        );
        assert!(vfs.validate(16384).is_err());
        vfs.dax_mappings.clear();

        // Overlapping moffset ranges.
        vfs.dax_mappings.insert(
            0,
            DaxMapping {
                foffset: 2 << 20,
                len: 2 << 20,
            },
        );
        vfs.dax_mappings.insert(
            1 << 20,
            DaxMapping {
                foffset: 0,
                len: 1 << 20,
            },
        );
        assert!(vfs.validate(16384).is_err());
        vfs.dax_mappings.clear();

        // Unaligned mapping (4 KiB aligned, not 16 KiB aligned).
        vfs.dax_mappings.insert(
            4096,
            DaxMapping {
                foffset: 2 << 20,
                len: 4096,
            },
        );
        assert!(vfs.validate(4096).is_ok());
        assert!(vfs.validate(16384).is_err());
        vfs.dax_mappings.clear();

        // Overflowing foffset + len.
        vfs.dax_mappings.insert(
            0,
            DaxMapping {
                foffset: u64::MAX - 4095,
                len: 16384,
            },
        );
        assert!(vfs.validate(4096).is_err());
    }

    #[test]
    fn dax_slot_segments_split_control_and_counters() {
        let cov_size = 4u64 << 20;
        let empty = BTreeMap::new();

        // 4 KiB and 16 KiB hosts split at exact COUNTERS_OFFSET (0x28000).
        for align in [4096u64, 16384u64] {
            let segs = dax_slot_segments_for(cov_size, &empty, align);
            assert_eq!(
                segs,
                vec![
                    DaxSlotSegment {
                        moffset: 0,
                        len: 0x28000,
                        foffset: 0,
                        dirty_log: true,
                    },
                    DaxSlotSegment {
                        moffset: 0x28000,
                        len: cov_size - 0x28000,
                        foffset: 0x28000,
                        dirty_log: false,
                    },
                ]
            );
        }

        // 64 KiB hosts align the split up to 0x30000 so memslots remain host-page aligned.
        let segs_64k = dax_slot_segments_for(cov_size, &empty, 65536);
        assert_eq!(segs_64k.len(), 2);
        assert_eq!((segs_64k[0].len, segs_64k[0].dirty_log), (0x30000, true));
        assert_eq!(
            (segs_64k[1].moffset, segs_64k[1].foffset, segs_64k[1].dirty_log),
            (0x30000, 0x30000, false)
        );

        // Non-identity remap straddling 0x28000 splits cleanly at backing 0x28000.
        let mut mappings = BTreeMap::new();
        mappings.insert(
            0x10_0000,
            DaxMapping {
                foffset: 0x20000,
                len: 0x20000,
            },
        );
        let segs = dax_slot_segments_for(cov_size, &mappings, 4096);
        let total: u64 = segs.iter().map(|s| s.len).sum();
        assert_eq!(total, cov_size);
        let mut cursor = 0u64;
        for s in &segs {
            assert_eq!(s.moffset, cursor);
            cursor += s.len;
            if s.dirty_log {
                assert!(s.foffset + s.len <= 0x28000);
            } else {
                assert!(s.foffset >= 0x28000);
            }
        }
        assert!(
            segs.iter()
                .any(|s| s.moffset == 0x10_0000 && s.len == 0x8000 && s.dirty_log)
        );
        assert!(
            segs.iter()
                .any(|s| s.moffset == 0x10_8000 && s.len == 0x18000 && !s.dirty_log)
        );
    }
}
