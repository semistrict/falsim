//! Keyframes: capturing a machine at a step, and restoring it.
//!
//! A keyframe holds everything that decides what the machine does next:
//! the vCPU's registers, extended state, MSRs, local APIC and pending
//! events, the in-kernel interrupt controllers, the monitor's own device
//! state, and guest memory. Memory is stored as page hashes in a page
//! store, and only the pages written since the previous keyframe, which
//! KVM's dirty log names, so a chain of keyframes costs about what the
//! guest wrote between them.
//!
//! Restoring a keyframe and running on reaches the same steps with the
//! same events as the original run did; `falsim replay --from` checks it.

use anyhow::{Context, Result, bail};
use kvm_bindings::{
    KVM_IRQCHIP_IOAPIC, KVM_IRQCHIP_PIC_MASTER, KVM_IRQCHIP_PIC_SLAVE, Msrs, kvm_debugregs,
    kvm_irqchip, kvm_lapic_state, kvm_mp_state, kvm_msr_entry, kvm_regs, kvm_sregs,
    kvm_vcpu_events, kvm_xcrs, kvm_xsave,
};
use serde::{Deserialize, Serialize};

use crate::layout::PAGE_SIZE;
use crate::pv::Clock;
use crate::{Config, DirtyLog, Machine};

pub use crate::memory::Pages;

/// Puts the attributes of FS, GS, LDTR and TR in `sregs` back as the CPU had
/// them, when `nested`, captured with it, shows them.
///
/// AMD's KVM works out the attributes it reports in [`kvm_sregs`]: it shows a
/// loaded TR busy, where the CPU keeps it available, sets the accessed bit of
/// FS and GS, and takes the G bit from the limit. Setting those would leave
/// other bits in the CPU than it had, and a guest hypervisor's VMSAVE copies
/// them to memory. In guest mode the nested state holds KVM's save area, with
/// the bits as they were, and KVM sets a segment to just what it is given.
/// Outside it nothing shows them, so the guest kernel settles what it saves
/// (see guest/linux/falsim-svm-segments.patch).
fn restore_raw_attributes(sregs: &mut kvm_sregs, nested: &[u8]) {
    const SAVE_AREA: usize = crate::X86_NESTED_STATE_HDR_LEN + 0x400;
    let format = nested.get(2..4).map(|b| u16::from_le_bytes([b[0], b[1]]));
    if format != Some(crate::KVM_STATE_NESTED_FORMAT_SVM)
        || nested.len() != crate::X86_NESTED_STATE_VMCS12_LEN
    {
        return;
    }
    for (segment, at) in [
        (&mut sregs.fs, 0x40),
        (&mut sregs.gs, 0x50),
        (&mut sregs.ldt, 0x70),
        (&mut sregs.tr, 0x90),
    ] {
        // A segment there is its selector, attributes, limit and base.
        let at = SAVE_AREA + at + 2;
        let [low, high] = [nested[at], nested[at + 1]];
        segment.type_ = low & 0xf;
        segment.s = (low >> 4) & 1;
        segment.dpl = (low >> 5) & 3;
        segment.present = low >> 7;
        segment.avl = high & 1;
        segment.l = (high >> 1) & 1;
        segment.db = (high >> 2) & 1;
        segment.g = (high >> 3) & 1;
        segment.unusable = u8::from(segment.present == 0);
    }
}

/// The hash the all-zero page goes by; see falsim-store.
pub const ZERO_PAGE: [u8; 32] = [0; 32];

/// A machine at a step. The default is an empty one with no pages, for
/// tests of what reads only a keyframe's pages.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Keyframe {
    pub step: u64,
    /// The step of the keyframe whose memory this one's pages are written
    /// over, or None when this one holds every non-zero page.
    pub parent: Option<u64>,
    pub(crate) cpu: CpuState,
    pub(crate) irqchips: Vec<Vec<u8>>,
    pub(crate) devices: DeviceState,
    /// Guest page numbers and the hashes of their contents.
    pub pages: Vec<(u32, [u8; 32])>,
}

/// A keyframe without its pages: the fields of [`Keyframe`] before
/// `pages`, in its order, so a reader can decode them with serde and
/// read the pages, most of a keyframe's bytes, straight from the bytes.
#[derive(Debug, Deserialize)]
pub struct KeyframeHead {
    step: u64,
    parent: Option<u64>,
    cpu: CpuState,
    irqchips: Vec<Vec<u8>>,
    devices: DeviceState,
}

impl Keyframe {
    /// The keyframe `head` begins, with `pages`.
    pub fn from_head(head: KeyframeHead, pages: Vec<(u32, [u8; 32])>) -> Keyframe {
        Keyframe {
            step: head.step,
            parent: head.parent,
            cpu: head.cpu,
            irqchips: head.irqchips,
            devices: head.devices,
            pages,
        }
    }

    /// Out-of-band VirtIO-MMIO device state serialized in versioned envelopes.
    pub fn virtio_state(&self) -> &crate::virtio_mmio::VirtioDevicesSnapshot {
        &self.devices.virtio
    }

    /// Replaces the out-of-band VirtIO-MMIO device state after decoding a
    /// versioned envelope.
    pub fn set_virtio_state(&mut self, virtio: crate::virtio_mmio::VirtioDevicesSnapshot) {
        self.devices.virtio = virtio;
    }

    /// Guest physical address of `falsim_shared` if setup completed before capture.
    pub fn shared_gpa(&self) -> Option<u64> {
        self.devices.shared
    }

    /// Returns a zeroed keyframe whose architecture-specific CPU state blobs
    /// have valid sizes for `state_differences` in unit tests.
    #[doc(hidden)]
    pub fn blank_for_test() -> Keyframe {
        Keyframe {
            cpu: CpuState {
                regs: pod(&kvm_regs::default()),
                sregs: pod(&kvm_sregs::default()),
                xsave: pod(&kvm_xsave::default()),
                xcrs: pod(&kvm_xcrs::default()),
                lapic: pod(&kvm_lapic_state::default()),
                msrs: Vec::new(),
                events: pod(&kvm_vcpu_events::default()),
                debugregs: pod(&kvm_debugregs::default()),
                mp_state: pod(&kvm_mp_state::default()),
                nested_state: None,
            },
            ..Keyframe::default()
        }
    }

    /// Out-of-band x86_64 KVM nested state (`kvm_nested_state`) serialized in
    /// versioned envelopes when `nested_kvm` is enabled.
    pub fn nested_state(&self) -> Option<&[u8]> {
        self.cpu.nested_state.as_deref()
    }

    /// Replaces the out-of-band x86_64 KVM nested state after decoding a
    /// versioned envelope.
    pub fn set_nested_state(&mut self, nested_state: Option<Vec<u8>>) {
        self.cpu.nested_state = nested_state;
    }

    /// Whether the guest's last exit said nothing is runnable with no timer
    /// armed. Stored out-of-band in format 4+ keyframes so historical
    /// v1/v2/v3 keyframes and `.ckf` envelopes remain byte-for-byte decodable.
    pub fn monitor_idle(&self) -> bool {
        self.devices.idle
    }

    /// Sets the monitor's idle flag after decoding a versioned keyframe
    /// envelope.
    pub fn set_monitor_idle(&mut self, idle: bool) {
        self.devices.idle = idle;
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub(crate) struct CpuState {
    pub(crate) regs: Vec<u8>,
    pub(crate) sregs: Vec<u8>,
    pub(crate) xsave: Vec<u8>,
    pub(crate) xcrs: Vec<u8>,
    pub(crate) lapic: Vec<u8>,
    pub(crate) msrs: Vec<(u32, u64)>,
    pub(crate) events: Vec<u8>,
    pub(crate) debugregs: Vec<u8>,
    pub(crate) mp_state: Vec<u8>,
    /// x86_64 `kvm_nested_state` bytes (VMX VMXON/VMCS12 or SVM GIF/VMCB12).
    pub(crate) nested_state: Option<Vec<u8>>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub(crate) struct DeviceState {
    pub(crate) now: u64,
    pub(crate) deadline: Option<u64>,
    pub(crate) shared: Option<u64>,
    pub(crate) epoch: u64,
    pub(crate) step: u64,
    /// Guest branches counted so far, when virtual time follows them.
    pub(crate) branches: u64,
    /// VirtIO-MMIO device state.
    pub(crate) virtio: crate::virtio_mmio::VirtioDevicesSnapshot,
    /// Whether the guest's last exit said nothing is runnable with no
    /// timer armed. A keyframe taken right at that exit restores a machine
    /// that stops there as stalled, as the recording did.
    pub(crate) idle: bool,
}

/// XSTATE_BV, the XSAVE header's bitmap of the parts the area holds: the
/// index of its low word in `kvm_xsave::region`, at byte 512.
const XSTATE_BV_WORD: usize = 512 / size_of::<u32>();

/// The XSTATE_BV bits of x87 and SSE.
const X87_AND_SSE: u32 = 0b11;

/// `xsave` with x87 and SSE marked in use in its header.
///
/// A CPU may clear a part's header bit while the part holds its init
/// values, and kinds of core differ in when they do (see the guest's
/// falsim-xstate.patch): the same machine read on an Intel performance
/// core and on an efficient core would differ in XSTATE_BV alone. KVM
/// writes the init values into the area for a part whose bit is clear, so
/// setting the bits changes no register. Restoring the keyframe then marks
/// both parts in use on every Intel core, as the guest kernel's own saves
/// do.
fn x87_and_sse_in_use(mut xsave: kvm_xsave) -> kvm_xsave {
    xsave.region[XSTATE_BV_WORD] |= X87_AND_SSE;
    xsave
}

/// The bytes of a plain KVM structure.
pub(crate) fn pod<T>(value: &T) -> Vec<u8> {
    // SAFETY: the KVM structures saved here are plain C structs with no
    // pointers, so their bytes are their value.
    unsafe { std::slice::from_raw_parts((value as *const T).cast::<u8>(), size_of::<T>()) }.to_vec()
}

/// A plain KVM structure back from its bytes.
pub(crate) fn unpod<T: Default>(bytes: &[u8]) -> Result<T> {
    if bytes.len() != size_of::<T>() {
        bail!(
            "keyframe holds {} bytes for a {}-byte {}",
            bytes.len(),
            size_of::<T>(),
            std::any::type_name::<T>()
        );
    }
    let mut value = T::default();
    // SAFETY: as in pod, and the length matches.
    unsafe {
        std::ptr::copy_nonoverlapping(
            bytes.as_ptr(),
            (&mut value as *mut T).cast::<u8>(),
            bytes.len(),
        );
    }
    Ok(value)
}

const IRQCHIPS: [u32; 3] = [
    KVM_IRQCHIP_PIC_MASTER,
    KVM_IRQCHIP_PIC_SLAVE,
    KVM_IRQCHIP_IOAPIC,
];

/// How many pages a keyframe hands the page store at once: enough for the
/// store to share among its threads, and few enough that the list of them
/// and their hashes stays small in a full keyframe, which puts every page
/// of the machine. Put all at once, a 1 GiB machine's 262,144 pages took
/// 12 MiB more at the peak of a run of echo.
#[cfg(not(test))]
const PUT_AT_ONCE: usize = 16_384;
#[cfg(test)]
const PUT_AT_ONCE: usize = 16;

/// Puts the pages of `ram` at `indices` into `pages`, PUT_AT_ONCE at a
/// time, and returns the ones a keyframe over `parent` lists, with their
/// hashes: all of them for a delta, and for a full keyframe, without a
/// parent, the ones that are not zero.
fn put_pages(
    pages: &mut dyn Pages,
    ram: &[u8],
    indices: &[usize],
    parent: Option<u64>,
) -> Result<Vec<(u32, [u8; 32])>> {
    let mut stored = Vec::new();
    for batch in indices.chunks(PUT_AT_ONCE) {
        let contents: Vec<&[u8]> = batch
            .iter()
            .map(|&i| &ram[i * PAGE_SIZE..(i + 1) * PAGE_SIZE])
            .collect();
        let hashes = pages.put_all(&contents)?;
        if hashes.len() != batch.len() {
            bail!(
                "{} pages were put and {} hashes came back",
                batch.len(),
                hashes.len()
            );
        }

        // A full keyframe need not list pages that are zero anyway.
        for (&i, hash) in batch.iter().zip(hashes) {
            if parent.is_some() || hash != ZERO_PAGE {
                stored.push((i as u32, hash));
            }
        }
    }
    Ok(stored)
}

/// Raw captured VM state + dirty page contents, produced on a node's vCPU
/// thread so [`finish_keyframe`] can hash and store the pages into a
/// non-`Send` [`Pages`] store on the coordinator thread.
#[derive(Debug)]
pub struct PreparedKeyframe {
    step: u64,
    pub(crate) parent: Option<u64>,
    cpu: CpuState,
    irqchips: Vec<Vec<u8>>,
    devices: DeviceState,
    indices: Vec<usize>,
    /// Contiguous raw bytes of each page in `indices` (`indices.len() * PAGE_SIZE`).
    data: Vec<u8>,
}

/// Finishes a [`PreparedKeyframe`] by hashing and storing its captured pages
/// into `pages`.
pub fn finish_keyframe(prepared: PreparedKeyframe, pages: &mut dyn Pages) -> Result<Keyframe> {
    let mut stored = Vec::new();
    for (batch_idx, batch) in prepared.indices.chunks(PUT_AT_ONCE).enumerate() {
        let base = batch_idx * PUT_AT_ONCE;
        let contents: Vec<&[u8]> = (0..batch.len())
            .map(|offset| {
                let start = (base + offset) * PAGE_SIZE;
                &prepared.data[start..start + PAGE_SIZE]
            })
            .collect();
        let hashes = pages.put_all(&contents)?;
        if hashes.len() != batch.len() {
            bail!(
                "{} pages were put and {} hashes came back",
                batch.len(),
                hashes.len()
            );
        }
        for (&i, hash) in batch.iter().zip(hashes) {
            if prepared.parent.is_some() || hash != ZERO_PAGE {
                stored.push((i as u32, hash));
            }
        }
    }
    Ok(Keyframe {
        step: prepared.step,
        parent: prepared.parent,
        cpu: prepared.cpu,
        irqchips: prepared.irqchips,
        devices: prepared.devices,
        pages: stored,
    })
}

impl Machine {
    /// Captures all KVM/vCPU state and dirty page bytes on the vCPU's own
    /// thread without touching a [`Pages`] store, so a parallel cluster worker
    /// never leaves its pinned thread to take a keyframe.
    pub fn prepare_keyframe(&mut self, parent: Option<u64>) -> Result<PreparedKeyframe> {
        self.check_not_poisoned()?;
        self.complete_pending_exit()?;

        let _ = self.dirty_pages()?;
        // `keyframe_dirty_pages` retains every drained dirty page until the
        // coordinator commits the prepared keyframe via `commit_prepared_keyframe`,
        // so a store or sibling failure never drops delta pages (#1199).
        let mut indices: Vec<usize> = match parent {
            None => self.dev.ram.written_pages(),
            Some(_) => self.dev.keyframe_dirty_pages.to_vec(),
        };
        if let Some(shared) = self.dev.shared {
            indices.push(shared as usize / PAGE_SIZE);
        }
        self.dev.exclude_cov_counter_pages(&mut indices);
        if !indices.is_empty() {
            indices.sort_unstable();
            indices.dedup();
        }

        let ram = self.dev.ram.as_slice();
        let mut data = Vec::with_capacity(indices.len() * PAGE_SIZE);
        for &i in &indices {
            data.extend_from_slice(&ram[i * PAGE_SIZE..(i + 1) * PAGE_SIZE]);
        }

        let (cpu, irqchips, devices) = self.state()?;
        Ok(PreparedKeyframe {
            step: self.dev.step,
            parent,
            cpu,
            irqchips,
            devices,
            indices,
            data,
        })
    }

    /// Captures the machine into `pages` at its current step without clearing
    /// `keyframe_dirty_pages` or anchoring `origin`. Call
    /// [`Machine::commit_prepared_keyframe`] once every sibling in a cluster
    /// snapshot has persisted and synced so a partial failure never drops
    /// dirty RAM pages before a retry.
    pub(crate) fn stage_keyframe(
        &mut self,
        pages: &mut dyn Pages,
        parent: Option<u64>,
    ) -> Result<Keyframe> {
        self.check_not_poisoned()?;
        self.complete_pending_exit()?;

        // The dirty log is read even for a full keyframe, to clear it, so
        // the next keyframe's delta starts here; reading it also marks the
        // pages it names among the pages written since the machine was
        // made, and retains them in `keyframe_dirty_pages` until commit.
        let _ = self.dirty_pages()?;
        let mut indices: Vec<usize> = match parent {
            None => self.dev.ram.written_pages(),
            Some(_) => self.dev.keyframe_dirty_pages.to_vec(),
        };
        // The monitor writes the shared page and any RX ring slots itself,
        // and the dirty log only sees the guest's writes.
        if let Some(shared) = self.dev.shared {
            indices.push(shared as usize / PAGE_SIZE);
        }
        self.dev.exclude_cov_counter_pages(&mut indices);
        if !indices.is_empty() {
            indices.sort_unstable();
            indices.dedup();
        }

        let stored = put_pages(pages, self.dev.ram.as_slice(), &indices, parent)?;
        let (cpu, irqchips, devices) = self.state()?;
        Ok(Keyframe {
            step: self.dev.step,
            parent,
            cpu,
            irqchips,
            devices,
            pages: stored,
        })
    }

    /// Captures the machine at its current step. With a parent, only the
    /// pages written since the parent was captured are stored; without
    /// one, every page written since the machine was made, by boot, the
    /// guest, the monitor or a restore, which holds every page that is not
    /// zero. A full keyframe used to read all of memory to find them, a
    /// cost that grew with the machine's memory rather than with what was
    /// written, and faulted in every page the guest had not touched: a
    /// 1 GiB machine has 262,144 pages, of which the first keyframe of a
    /// run, at step 256, lists about 16,200. That keyframe took about
    /// 120 ms either way on a loaded host, hashing those pages and
    /// writing the file; what is saved is the memory walk, which a machine
    /// with more memory paid more for. A page a full keyframe does not
    /// list restores as zero.
    pub fn keyframe(&mut self, pages: &mut dyn Pages, parent: Option<u64>) -> Result<Keyframe> {
        let kf = self.stage_keyframe(pages, parent)?;
        let origin = (parent.is_none() && self.dirty_log == DirtyLog::On)
            .then(|| kf.pages.clone());
        self.commit_prepared_keyframe(origin);
        Ok(kf)
    }

    /// Captures a full standalone keyframe WITHOUT reading or clearing KVM's
    /// dirty-page log. Used for zero-perturbation live inspection (cloning a
    /// running cluster node into a throwaway VM while leaving the live node's
    /// delta keyframe chain intact).
    pub fn snapshot_non_destructive(&mut self, pages: &mut dyn Pages) -> Result<Keyframe> {
        self.complete_pending_exit()?;

        let ram = self.dev.ram.as_slice();
        let page_count = ram.len() / PAGE_SIZE;
        let skip = self.dev.cov_counter_page_range();
        let mut indices = Vec::new();
        for i in 0..page_count {
            if skip.as_ref().is_some_and(|r| r.contains(&i)) {
                continue;
            }
            let chunk = &ram[i * PAGE_SIZE..(i + 1) * PAGE_SIZE];
            if chunk.iter().any(|&b| b != 0) {
                indices.push(i);
            }
        }
        let stored = put_pages(pages, ram, &indices, None)?;
        let (cpu, irqchips, devices) = self.state()?;
        Ok(Keyframe {
            step: self.dev.step,
            parent: None,
            cpu,
            irqchips,
            devices,
            pages: stored,
        })
    }

    /// Completes the port or MMIO instruction of the last exit. KVM
    /// finishes one only on the next KVM_RUN, so right after an exit the
    /// vCPU still points at it. A run with immediate_exit set completes it
    /// without entering the guest, so the machine's state is after the
    /// instruction, as a keyframe or a checkpoint keeps it. Does nothing
    /// when no exit is pending.
    pub fn complete_pending_exit(&mut self) -> Result<()> {
        // immediate_exit is set for this one run only, however the run
        // ends: left set, every later run would return at once without
        // entering the guest. The exit borrows the vCPU, so the run's
        // result is kept in words until the flag is cleared.
        self.interrupt.set_immediate_exit(1);
        let ran = self.vcpu.run().map(|exit| format!("{exit:?}"));
        self.interrupt.set_immediate_exit(0);

        match ran {
            Err(e) if e.errno() == libc::EINTR => Ok(()),
            Err(e) => Err(e).context("completing the pending exit"),
            Ok(exit) => bail!("the vCPU ran while completing an exit: {exit}"),
        }
    }

    /// The vCPU's state, the interrupt controllers' and the monitor's.
    pub(crate) fn state(&self) -> Result<(CpuState, Vec<Vec<u8>>, DeviceState)> {
        self.state_inner(true)
    }

    /// Captures state for rewind rollback without flushing in-memory VirtIO-FS
    /// layers that the rewind is about to discard (and that stay untouched if
    /// `apply_state` fails before its infallible tail).
    pub(crate) fn state_without_flushing_fs(
        &self,
    ) -> Result<(CpuState, Vec<Vec<u8>>, DeviceState)> {
        self.state_inner(false)
    }

    fn state_inner(&self, flush_fs: bool) -> Result<(CpuState, Vec<Vec<u8>>, DeviceState)> {
        let mut irqchips = Vec::new();
        for id in IRQCHIPS {
            let mut chip = kvm_irqchip {
                chip_id: id,
                ..Default::default()
            };
            self.vm.get_irqchip(&mut chip)?;
            irqchips.push(pod(&chip));
        }
        let devices = DeviceState {
            now: self.dev.clock.now,
            deadline: self.dev.clock.deadline,
            shared: self.dev.shared,
            epoch: self.dev.epoch,
            step: self.dev.step,
            branches: self.branches(),
            virtio: crate::virtio_mmio::VirtioDevicesSnapshot {
                fs: self
                    .virtio_fs
                    .as_ref()
                    .map(|vfs| {
                        if flush_fs {
                            vfs.snapshot()
                        } else {
                            Ok(vfs.snapshot_without_flush())
                        }
                    })
                    .transpose()?,
                net: self
                    .virtio_net
                    .as_ref()
                    .map(crate::virtio_net::VirtioNet::snapshot),
                gpu: self
                    .virtio_gpu
                    .as_ref()
                    .map(crate::virtio_gpu::VirtioGpu::snapshot),
                input_ptr: self
                    .virtio_input_ptr
                    .as_ref()
                    .map(crate::virtio_input::VirtioInput::snapshot),
                input_kbd: self
                    .virtio_input_kbd
                    .as_ref()
                    .map(crate::virtio_input::VirtioInput::snapshot),
                blk: self
                    .virtio_blk
                    .as_ref()
                    .map(crate::virtio_blk::VirtioBlk::snapshot),
                root_blk: self
                    .virtio_root_blk
                    .as_ref()
                    .map(crate::virtio_blk::VirtioBlk::snapshot),
                console: self
                    .virtio_console
                    .as_ref()
                    .map(crate::virtio_console::VirtioConsole::snapshot),
                rng: self
                    .virtio_rng
                    .as_ref()
                    .map(crate::virtio_rng::VirtioRng::snapshot),
            },
            idle: self.dev.idle,
        };
        Ok((self.cpu_state()?, irqchips, devices))
    }

    fn cpu_state(&self) -> Result<CpuState> {
        let v = &self.vcpu;
        let nested_state = if self.config.nested_kvm {
            let mut buf = kvm_bindings::nested::KvmNestedStateBuffer::empty();
            let _ = v
                .nested_state(&mut buf)
                .context("capturing KVM nested state")?;
            let size = buf.size as usize;
            if !(crate::X86_NESTED_STATE_HDR_LEN..=crate::X86_NESTED_STATE_MAX_LEN).contains(&size) {
                bail!("KVM returned invalid nested state size {size}");
            }
            let bytes = pod(&buf)[..size].to_vec();
            crate::validate_x86_nested_state(&bytes)?;
            Some(bytes)
        } else {
            None
        };
        Ok(CpuState {
            regs: pod(&v.get_regs()?),
            sregs: pod(&v.get_sregs()?),
            xsave: pod(&x87_and_sse_in_use(v.get_xsave()?)),
            xcrs: pod(&v.get_xcrs()?),
            lapic: pod(&v.get_lapic()?),
            msrs: self.read_msrs()?,
            events: pod(&v.get_vcpu_events()?),
            debugregs: pod(&v.get_debug_regs()?),
            mp_state: pod(&v.get_mp_state()?),
            nested_state,
        })
    }

    /// Every MSR KVM lists that this vCPU can read. KVM stops a batch read
    /// at the first MSR it cannot read, so the batch resumes after it.
    fn read_msrs(&self) -> Result<Vec<(u32, u64)>> {
        let indices = cached_msr_index_list(&self.kvm)?;
        let mut out = Vec::with_capacity(indices.len());
        let mut at = 0;
        while at < indices.len() {
            let entries: Vec<kvm_msr_entry> = indices[at..]
                .iter()
                .map(|&index| kvm_msr_entry {
                    index,
                    ..Default::default()
                })
                .collect();
            let mut msrs = Msrs::from_entries(&entries)?;
            let n = self.vcpu.get_msrs(&mut msrs)?;
            out.extend(msrs.as_slice()[..n].iter().map(|e| (e.index, e.data)));
            at += n + 1;
        }
        Ok(out)
    }

    /// A machine restored from a chain of keyframes, the full one first and
    /// the one to restore last. `trace` is the run's trace, record by
    /// record, which the machine's read and write records and switches go
    /// on from at the last keyframe's step. A machine that takes neither
    /// keyframes nor checkpoints restores with `DirtyLog::Off`; see
    /// [`DirtyLog`].
    pub fn restore(
        config: &Config,
        chain: &[Keyframe],
        pages: &(dyn Pages + Sync),
        trace: &[(u64, Vec<u8>)],
        dirty_log: DirtyLog,
    ) -> Result<Machine> {
        let last = chain.last().context("restoring from no keyframes")?;
        let refs: Vec<&Keyframe> = chain.iter().collect();
        let ram_pages = crate::ram_pages_for_mem_bytes(config.mem_bytes)?;
        let restored = validate_keyframe_chain(&refs, ram_pages)?;
        let image = pages
            .fork_images()
            .map(|cache| cache.image(ram_pages * PAGE_SIZE, &restored, pages))
            .transpose()?;
        let mut m = Self::create_with_image(config, dirty_log, image.as_deref())?;
        debug_assert_eq!(m.dev.ram.len() / PAGE_SIZE, ram_pages);

        // Memory: each page once, with the contents the last keyframe that
        // lists it gives it, which a rewind to a checkpoint reads again.
        for (page, _) in &restored {
            if !m.dev.is_cov_counter_page(*page as usize) {
                m.dev.ram.mark_page(*page as usize);
            }
        }
        if image.is_none() {
            read_pages(m.dev.ram.as_mut_slice(), &restored, pages)?;
        }
        m.origin = crate::Origin::Restored(restored.into_iter().map(|(i, h)| (i, *h)).collect());
        m.keep_restore_image(image);
        // Start the dirty log, when there is one, afresh from the restored
        // memory.
        if m.dirty_log == DirtyLog::On {
            let _ = m.drain_dirty_log()?;
        }

        m.apply_state(&last.cpu, &last.irqchips, &last.devices)?;
        m.resume_records(trace, last.devices.step)?;
        Ok(m)
    }

    /// Sets the record encoders for a machine just put at a keyframe at
    /// `step`: a kernel that buffers read and write records has them
    /// encoded against the ones `trace`, the run's whole trace, holds up
    /// to the step, and the switches go on from the batches written by
    /// then and the switches up to the step that the run wrote in a batch
    /// after it.
    pub(crate) fn resume_records(&mut self, trace: &[(u64, Vec<u8>)], step: u64) -> Result<()> {
        self.dev.io = None;
        self.dev.switches = None;
        let Some(shared) = self.dev.shared else {
            return Ok(());
        };
        crate::pv::check_interface(self.dev.guest_interface(shared)?)?;
        let through = trace.partition_point(|(s, _)| *s <= step);
        let encoder = falsim_trace::io_records::Encoder::resume(&trace[..through])
            .context("reading the read and write records up to the keyframe")?;
        self.dev.io = Some(encoder);
        let buffered_switches =
            self.dev.guest_trace_flags(shared)? & crate::pv::TRACE_FLAG_BUFFER_SWITCH != 0;
        let encoder = if buffered_switches {
            falsim_trace::switches::Encoder::resume_through(trace, step)
        } else {
            falsim_trace::switches::Encoder::resume(trace, step)
        }
        .context("reading the context switches up to the keyframe")?;
        self.dev.switches = Some(encoder);
        Ok(())
    }

    /// Sets the vCPU, the interrupt controllers and the monitor's state to
    pub(crate) fn validate_state(
        &self,
        cpu: &CpuState,
        _irqchips: &[Vec<u8>],
        devices: &DeviceState,
    ) -> Result<()> {
        let _ = unpod::<kvm_mp_state>(&cpu.mp_state)?;
        let _ = unpod::<kvm_regs>(&cpu.regs)?;
        let _ = unpod::<kvm_sregs>(&cpu.sregs)?;
        let _ = unpod::<kvm_xsave>(&cpu.xsave)?;
        let _ = unpod::<kvm_xcrs>(&cpu.xcrs)?;
        let _ = unpod::<kvm_debugregs>(&cpu.debugregs)?;
        let _ = unpod::<kvm_lapic_state>(&cpu.lapic)?;
        match (self.blank_nested_state.as_ref(), cpu.nested_state.as_deref()) {
            (Some(blank), Some(bytes)) => {
                crate::validate_x86_nested_state(bytes)?;
                let got_format = u16::from_le_bytes(bytes[2..4].try_into().expect("two bytes"));
                let expected_format = blank.format;
                if got_format != expected_format {
                    bail!(
                        "snapshot x86 nested KVM state format ({got_format}) does not match host \
                         KVM nested format ({expected_format})"
                    );
                }
            }
            (Some(_), None) => {
                bail!("snapshot is missing required x86 nested KVM state for a nested_kvm=true VM");
            }
            (None, Some(_)) => {
                bail!("snapshot contains x86 nested KVM state but live VM has nested_kvm=false");
            }
            (None, None) => {}
        }
        devices.virtio.validate()?;
        devices.virtio.validate_features()?;
        if devices
            .virtio
            .fs
            .as_ref()
            .and_then(|fs| fs.source_root())
            .is_some()
            != self.config.sources.is_some()
        {
            bail!("snapshot source mounts disagree with the machine");
        }
        if let Some(saved) = devices.virtio.fs.as_ref() {
            if let Some(cov) = self.dev.cov_region {
                saved.validate_against_region(cov.addr, u64::from(cov.size), PAGE_SIZE as u64)?;
            } else {
                bail!("snapshot contains virtio-fs state but live VM has no coverage region");
            }
        }
        Ok(())
    }

    /// what a keyframe or checkpoint kept, on a machine that has not run
    /// since or has its pending exit completed. The guest's branch counter
    /// opens again from the kept count the next time the machine runs.
    pub(crate) fn apply_state(
        &mut self,
        cpu: &CpuState,
        irqchips: &[Vec<u8>],
        devices: &DeviceState,
    ) -> Result<()> {
        self.apply_state_inner(cpu, irqchips, devices, None, true)
    }

    pub(crate) fn apply_state_rollback(
        &mut self,
        cpu: &CpuState,
        irqchips: &[Vec<u8>],
        devices: &DeviceState,
    ) -> Result<()> {
        self.apply_state_inner(cpu, irqchips, devices, None, false)
    }

    pub(crate) fn apply_state_with_shared(
        &mut self,
        cpu: &CpuState,
        irqchips: &[Vec<u8>],
        devices: &DeviceState,
        validated_shared: Option<crate::checkpoint::ValidatedSharedPage>,
    ) -> Result<()> {
        self.apply_state_inner(cpu, irqchips, devices, validated_shared, true)
    }

    fn apply_state_inner(
        &mut self,
        cpu: &CpuState,
        irqchips: &[Vec<u8>],
        devices: &DeviceState,
        validated_shared: Option<crate::checkpoint::ValidatedSharedPage>,
        reset_fs_sources: bool,
    ) -> Result<()> {
        self.validate_state(cpu, irqchips, devices)?;
        // The vCPU, in the order Firecracker restores it: the MSRs after
        // the local APIC, the pending events last. Of the MSRs, the ones
        // this host's KVM can hold (see [`msrs_to_restore`]).
        let c = cpu;
        let v = &self.vcpu;
        // Leave any live VMXON or L2 guest mode before writing L1 registers,
        // sregs, and capability MSRs: Intel refuses VMX capability MSR writes
        // while in VMX operation, and KVM_SET_NESTED_STATE's leave-nested path
        // would otherwise discard registers written into vmcs02/vmcb02.
        if let Some(blank) = self.blank_nested_state.as_ref() {
            v.set_nested_state(blank)
                .context("leaving KVM nested mode before restore")?;
        }
        if let Some(shadow) = &self.shadow {
            shadow.forget(&self.vm, &self.dev.ram)?;
        }
        v.set_mp_state(unpod::<kvm_mp_state>(&c.mp_state)?)?;
        v.set_regs(&unpod::<kvm_regs>(&c.regs)?)?;
        let mut sregs = unpod::<kvm_sregs>(&c.sregs)?;
        if let Some(nested) = c.nested_state.as_deref() {
            restore_raw_attributes(&mut sregs, nested);
        }
        // Upstream Linux KVM's `__set_sregs` skips `kvm_mmu_reset_context` and
        // `KVM_REQ_TLB_FLUSH_GUEST` when CR0, CR3, CR4, and EFER all match the
        // live vCPU's values. An in-place restore or checkpoint rewind back to
        // the same CR3 can therefore retain stale guest TLB entries (including
        // global entries) under the same ASID/VPID, and AMD's `svm_leave_nested`
        // leaves `vmcb01->control.nested_cr3` stale when L1 and L2 share
        // paging-role bits. Toggling `CR4.PGE` (with `interrupt_bitmap` cleared
        // so pending IRQs are not queued twice) guarantees the final `set_sregs`
        // sees a CR4 transition and unconditionally runs both
        // `kvm_mmu_reset_context` and `KVM_REQ_TLB_FLUSH_GUEST`.
        const X86_CR4_PGE: u64 = 1 << 7;
        // On AMD SVM, `KVM_SET_NESTED_STATE` without `KVM_STATE_NESTED_GUEST_MODE`
        // calls `svm_leave_nested()`, which does NOT reset `svm->nested.last_vmcb12_gpa`
        // or free `vmcb02`. If a later branch ran L2 with the same `vmcb12` GPA
        // (for instance, tearing down L2 via `reboot=t` which zeroes `IDTR`), an
        // in-place rewind leaves `last_vmcb12_gpa == vmcb12_gpa` and stale `vmcb02`
        // state; on the next `VMRUN`, KVM honors `vmcb12->control.clean`
        // (`VMCB_SEG`, `VMCB_DT`, `VMCB_DR`, `VMCB_CET`) and skips reloading those
        // fields from the rewound `vmcb12`, stamping stale `GDTR`/`IDTR`/`SS` back
        // into `vmcb12` on exit and immediately triple-faulting L2. Clearing
        // `EFER.SVME` in the reset pass triggers `svm_set_efer()` ->
        // `svm_free_nested()`, resetting `last_vmcb12_gpa = INVALID_GPA` and
        // reallocating a clean `vmcb02` when the target `sregs` restores `EFER.SVME`.
        const X86_EFER_SVME: u64 = 1 << 12;
        let mut reset_sregs = sregs;
        reset_sregs.cr4 ^= X86_CR4_PGE;
        if self.config.nested_kvm {
            reset_sregs.efer &= !X86_EFER_SVME;
        }
        reset_sregs.interrupt_bitmap = [0; 4];
        v.set_sregs(&reset_sregs)?;
        v.set_sregs(&sregs)?;
        // Linux KVM's `__set_sregs_common` ignores `svm_set_efer()`'s return
        // code: if `svm_allocate_nested()` fails under memory pressure while
        // re-enabling `EFER.SVME`, KVM restores the prior `EFER` (`SVME=0`)
        // while `KVM_SET_SREGS` still returns 0, and `KVM_SET_NESTED_STATE`
        // accepts a header-only `GIF_SET` blob with `SVME=0`. Read back `sregs`
        // so we fail closed instead of resuming L1 with virtualization disabled.
        if self.config.nested_kvm && (sregs.efer & X86_EFER_SVME) != 0 {
            let actual_efer = v.get_sregs()?.efer;
            #[cfg(test)]
            let actual_efer = if take_inject_svme_re_enable_failure() {
                actual_efer & !X86_EFER_SVME
            } else {
                actual_efer
            };
            if (actual_efer & X86_EFER_SVME) == 0 {
                bail!(
                    "KVM did not re-enable EFER.SVME after nested state reset \
                     (actual efer={actual_efer:#x})"
                );
            }
        }
        // SAFETY: a kvm_xsave read back from this CPU model's KVM.
        unsafe { v.set_xsave(&unpod::<kvm_xsave>(&c.xsave)?)? };
        v.set_xcrs(&unpod::<kvm_xcrs>(&c.xcrs)?)?;
        v.set_debug_regs(&unpod::<kvm_debugregs>(&c.debugregs)?)?;
        let lapic = unpod::<kvm_lapic_state>(&c.lapic)?;
        v.set_lapic(&lapic)?;
        let listed = cached_msr_index_list(&self.kvm)?;
        let entries: Vec<kvm_msr_entry> = msrs_to_restore_sorted(&c.msrs, listed)
            .into_iter()
            .map(|(index, data)| kvm_msr_entry {
                index,
                data,
                ..Default::default()
            })
            .collect();
        let msrs = Msrs::from_entries(&entries)?;
        let n = v.set_msrs(&msrs)?;
        if n != entries.len() {
            bail!(
                "KVM took {n} of {} MSRs; the next was {}, recorded as {:#x}",
                entries.len(),
                crate::state::msr_name(entries[n].index),
                entries[n].data
            );
        }
        if self.config.nested_kvm
            && let Some(bytes) = c.nested_state.as_deref()
        {
            let mut buf = kvm_bindings::nested::KvmNestedStateBuffer::empty();
            // SAFETY: `KvmNestedStateBuffer` is a plain C layout with valid
            // bit patterns; `validate_state` confirmed `bytes.len() <= size_of`.
            unsafe {
                std::ptr::copy_nonoverlapping(
                    bytes.as_ptr(),
                    (&raw mut buf).cast::<u8>(),
                    bytes.len(),
                );
            }
            v.set_nested_state(&buf)
                .context("restoring KVM nested state")?;
        }
        let events = unpod::<kvm_vcpu_events>(&c.events)?;
        v.set_vcpu_events(&events)?;

        for chip in irqchips {
            self.vm.set_irqchip(&unpod::<kvm_irqchip>(chip)?)?;
        }

        let d = devices;
        self.dev.clock = Clock {
            now: d.now,
            deadline: d.deadline,
            quantum: self.config.quantum,
        };
        self.dev.shared = d.shared;
        // A keyframe taken after setup restores the interface the guest
        // kernel named then, which must be one this monitor speaks.
        self.dev.net_rx_ring = None;
        self.dev.net_rx_slots = 0;
        self.dev.swcount_buf = None;
        self.dev.swcount_target_written = 0;
        let mut trace_flags = 0u32;
        let mut shared_pending = 0u32;
        if let Some(shared) = self.dev.shared {
            if let Some(vs) = validated_shared {
                self.dev.net_rx_ring = vs.net_rx_ring;
                self.dev.net_rx_slots = vs.net_rx_slots;
                self.dev.swcount_buf = vs.swcount_buf;
                self.dev.swcount_target_written = vs.swcount_target;
                trace_flags = vs.trace_flags;
                shared_pending = vs.pending;
            } else {
                crate::pv::check_interface(self.dev.guest_interface(shared)?)?;
                trace_flags = self.dev.guest_trace_flags(shared)?;
                let mut pending_b = [0u8; 4];
                self.dev
                    .ram
                    .read(shared + crate::pv::SHARED_PENDING, &mut pending_b)?;
                shared_pending = u32::from_le_bytes(pending_b);
                if self.config.net.is_some() {
                    let mut ring_b = [0u8; 8];
                    let mut slots_b = [0u8; 4];
                    self.dev
                        .ram
                        .read(shared + crate::pv::SHARED_NET_RX_RING, &mut ring_b)?;
                    self.dev
                        .ram
                        .read(shared + crate::pv::SHARED_NET_RX_SLOTS, &mut slots_b)?;
                    let ring = u64::from_le_bytes(ring_b);
                    let slots = u32::from_le_bytes(slots_b);
                    if ring != 0 && (1..=crate::pv::NET_RX_SLOTS_MAX).contains(&slots) {
                        self.dev.net_rx_ring = Some(ring);
                        self.dev.net_rx_slots = slots;
                    }
                }
            }
        }
        self.dev.tx_queue.clear();
        self.dev.tx_pending = None;
        self.dev.net_rx_pending = false;
        self.dev.apply_negotiated_flags(trace_flags);
        self.dev.virtio_irq_pending = self.dev.fast_virtio
            && (shared_pending & crate::pv::PENDING_VIRTIO_FAST != 0)
            && !lapic_callback_in_flight(&lapic, &events);
        self.dev.monitor_dirty_pages.clear();
        self.dev.record_buffer.clear();
        self.dev.event_buffer.clear();
        self.dev.event_pending = false;
        self.dev.epoch = d.epoch;
        self.dev.step = d.step;
        self.dev.stop = None;
        self.dev.inspect = false;
        self.dev.idle = d.idle;
        self.dev.input_sent = false;
        self.dev.timer_armed_at = None;
        self.work = None;
        let prev_dax = self
            .virtio_fs
            .as_ref()
            .map(|vfs| vfs.dax_mappings().clone())
            .unwrap_or_default();
        let next_dax = if self.virtio_fs.is_some() {
            d.virtio
                .fs
                .as_ref()
                .map(|vfs| vfs.dax_mappings().clone())
                .unwrap_or_default()
        } else {
            std::collections::BTreeMap::new()
        };
        let fast_virtio = self.dev.fast_virtio;
        if self.virtio_fs.is_some() {
            let fs_irq = d.virtio.fs.as_ref().is_some_and(|s| s.irq_pending());
            self.vm
                .set_irq_line(crate::layout::VIRTIO_FS_IRQ, !fast_virtio && fs_irq)
                .context("restoring virtio-fs IRQ line")?;
        }
        if let Some(net) = self.virtio_net.as_mut() {
            if let Some(snap) = d.virtio.net.as_ref() {
                net.restore(snap);
            } else {
                net.reset();
            }
            self.vm
                .set_irq_line(
                    crate::layout::VIRTIO_NET_IRQ,
                    !fast_virtio && net.irq_pending(),
                )
                .context("restoring virtio-net IRQ line")?;
        }
        if let Some(gpu) = self.virtio_gpu.as_mut() {
            if let Some(snap) = d.virtio.gpu.as_ref() {
                gpu.restore(snap);
            } else {
                gpu.reset();
            }
            self.vm
                .set_irq_line(
                    crate::layout::VIRTIO_GPU_IRQ,
                    !fast_virtio && gpu.irq_pending(),
                )
                .context("restoring virtio-gpu IRQ line")?;
        }
        if let Some(ptr) = self.virtio_input_ptr.as_mut() {
            if let Some(snap) = d.virtio.input_ptr.as_ref() {
                ptr.restore(snap);
            } else {
                ptr.reset();
            }
            self.vm
                .set_irq_line(
                    crate::layout::VIRTIO_INPUT_PTR_IRQ,
                    !fast_virtio && ptr.irq_pending(),
                )
                .context("restoring virtio-input pointer IRQ line")?;
        }
        if let Some(kbd) = self.virtio_input_kbd.as_mut() {
            if let Some(snap) = d.virtio.input_kbd.as_ref() {
                kbd.restore(snap);
            } else {
                kbd.reset();
            }
            self.vm
                .set_irq_line(
                    crate::layout::VIRTIO_INPUT_KBD_IRQ,
                    !fast_virtio && kbd.irq_pending(),
                )
                .context("restoring virtio-input keyboard IRQ line")?;
        }
        if let Some(snap) = d.virtio.blk.as_ref() {
            if self.virtio_console.is_none() {
                bail!("cannot restore virtio-blk snapshot onto a machine without VirtIO v2");
            }
            if self.virtio_blk.is_none() && self.dev.disk.is_none() && !self.config.disk_attached {
                bail!("cannot restore virtio-blk snapshot onto a diskless VM");
            }
            let blk = self.virtio_blk.get_or_insert_with(|| {
                crate::virtio_blk::VirtioBlk::new(
                    snap.capacity_sectors
                        .saturating_mul(crate::disk::SECTOR_SIZE as u64),
                )
            });
            blk.restore(snap);
            self.dev.virtio_blk_enabled = true;
            self.vm
                .set_irq_line(
                    crate::layout::VIRTIO_BLK_IRQ,
                    !fast_virtio && blk.irq_pending(),
                )
                .context("restoring virtio-blk IRQ line")?;
        } else {
            let had_blk = self.virtio_blk.take().is_some();
            self.dev.virtio_blk_enabled = false;
            if had_blk {
                self.vm
                    .set_irq_line(crate::layout::VIRTIO_BLK_IRQ, false)
                    .context("clearing virtio-blk IRQ line")?;
            }
        }
        if let Some(snap) = d.virtio.root_blk.as_ref() {
            let Some(blk) = self.virtio_root_blk.as_mut() else {
                bail!("cannot restore virtio-root-blk snapshot onto a VM without root_blk");
            };
            blk.restore(snap);
            self.vm
                .set_irq_line(
                    crate::layout::VIRTIO_ROOT_BLK_IRQ,
                    !fast_virtio && blk.irq_pending(),
                )
                .context("restoring virtio-root-blk IRQ line")?;
        } else if let Some(blk) = self.virtio_root_blk.as_mut() {
            blk.reset();
            self.vm
                .set_irq_line(crate::layout::VIRTIO_ROOT_BLK_IRQ, false)
                .context("clearing virtio-root-blk IRQ line")?;
        }
        if let Some(con) = self.virtio_console.as_mut() {
            if let Some(snap) = d.virtio.console.as_ref() {
                con.restore(snap);
            } else {
                con.reset();
            }
            self.vm
                .set_irq_line(
                    crate::layout::VIRTIO_CONSOLE_IRQ,
                    !fast_virtio && con.irq_pending(),
                )
                .context("restoring virtio-console IRQ line")?;
            self.dev.virtio_console_pending = con.irq_pending();
        } else {
            self.dev.virtio_console_pending = false;
        }
        if let Some(rng) = self.virtio_rng.as_mut() {
            if let Some(snap) = d.virtio.rng.as_ref() {
                rng.restore(snap);
            } else {
                rng.reset();
            }
            self.vm
                .set_irq_line(
                    crate::layout::VIRTIO_RNG_IRQ,
                    !fast_virtio && rng.irq_pending(),
                )
                .context("restoring virtio-rng IRQ line")?;
        }
        self.work_base = d.branches;
        self.branch_stop = None;
        self.crossing = None;
        self.exception_trap = None;
        self.reset_preemption()?;
        // Apply KVM DAX memslots as the final fallible step immediately before
        // the infallible VirtIO-FS commit so any earlier KVM ioctl error leaves
        // both the hypervisor DAX slots and `self.virtio_fs` in sync at
        // `prev_dax` for rollback.
        if prev_dax != next_dax
            && let Some(cov) = self.dev.cov_region
        {
            crate::apply_kvm_dax_mappings(
                &self.vm,
                &mut self.dax_slots,
                self.dirty_log,
                self.manual_dirty_log.initially_set,
                &mut self.dev.monitor_dirty_pages,
                &mut self.checkpoints.since,
                cov,
                self.dev.ram.host_addr(),
                self.dev.ram.len(),
                &prev_dax,
                &next_dax,
            )?;
            if let Some(shadow) = &self.shadow
                && let Err(e) = shadow.slots_changed()
            {
                if let Err(rb_err) = crate::apply_kvm_dax_mappings(
                    &self.vm,
                    &mut self.dax_slots,
                    self.dirty_log,
                    self.manual_dirty_log.initially_set,
                    &mut self.dev.monitor_dirty_pages,
                    &mut self.checkpoints.since,
                    cov,
                    self.dev.ram.host_addr(),
                    self.dev.ram.len(),
                    &next_dax,
                    &prev_dax,
                ) {
                    let msg = format!(
                        "{}: restoring KVM DAX mappings after shadow refresh error ({e:#}) failed: {rb_err:#}",
                        crate::checkpoint::REWIND_ROLLBACK_FAILED_MARKER
                    );
                    self.dev.poisoned = Some(msg.clone());
                    return Err(e.context(msg));
                }
                return Err(e);
            }
            self.checkpoints.dirty_log_synced = false;
        }
        // Commit VirtIO-FS state last (infallible) so any earlier KVM ioctl
        // error leaves live in-memory VirtIO-FS layers untouched for rollback.
        if let Some(vfs) = self.virtio_fs.as_mut() {
            if let Some(saved) = d.virtio.fs.as_ref() {
                vfs.restore_from_with_reset(saved, reset_fs_sources);
            } else {
                vfs.reset();
            }
        }
        Ok(())
    }
}

/// Reads each of `restored`, a page number and its hash, from `pages`
/// into its page of `ram`. Each page is written by one thread only, so the
/// memory comes out the same however the reads are shared.
pub(crate) fn read_pages(
    ram: &mut [u8],
    restored: &[(u32, &[u8; 32])],
    pages: &(dyn Pages + Sync),
) -> Result<()> {
    if restored.is_empty() {
        return Ok(());
    }
    // Each restored page's own slice of the memory, paired with its hash.
    let mut slots: Vec<Option<&mut [u8]>> = ram.chunks_mut(PAGE_SIZE).map(Some).collect();
    let mut work: Vec<(&[u8; 32], &mut [u8])> = Vec::with_capacity(restored.len());
    for &(index, hash) in restored {
        let slot = slots
            .get_mut(index as usize)
            .and_then(Option::take)
            .with_context(|| format!("page {index} is restored twice or past the memory"))?;
        work.push((hash, slot));
    }
    pages.get_many(&mut work)
}

/// Validates a single-boot RAM keyframe chain (full keyframe first and every
/// page index inside `ram_pages`), returning the final non-zero page map.
/// Shared by [`Machine::restore`], cluster restore, and `falsim gc`.
pub fn validate_keyframe_chain<'k>(
    chain: &[&'k Keyframe],
    ram_pages: usize,
) -> Result<Vec<(u32, &'k [u8; 32])>> {
    let first = chain.first().context("restoring from no keyframes")?;
    if first.parent.is_some() {
        bail!("a keyframe chain must start with a full keyframe");
    }
    final_pages(chain.iter().copied(), ram_pages)
}

/// The pages restoring `chain` leaves non-zero, in page order, each once
/// with the hash of the contents the last keyframe that lists it gives it:
/// each keyframe's pages are written over the ones before it. A page whose
/// last contents are zero is left out, since a new machine's memory is
/// zero. A chain of keyframes taken while a run executes lists the pages a
/// build keeps rewriting many times over, so this reads each from the
/// store once instead of once per keyframe. Fails when a page is past the
/// machine's `ram_pages`.
pub(crate) fn final_pages<'k>(
    chain: impl IntoIterator<Item = &'k Keyframe>,
    ram_pages: usize,
) -> Result<Vec<(u32, &'k [u8; 32])>> {
    let mut last: Vec<Option<&[u8; 32]>> = vec![None; ram_pages];
    for kf in chain {
        for (index, hash) in &kf.pages {
            let slot = last
                .get_mut(*index as usize)
                .context("keyframe page is outside the VM's memory")?;
            *slot = Some(hash);
        }
    }
    Ok((0u32..)
        .zip(last)
        .filter_map(|(index, hash)| Some((index, hash?)))
        .filter(|(_, hash)| **hash != ZERO_PAGE)
        .collect())
}

/// Returns the host KVM's sorted MSR index list, queried once per process so
/// hot `apply_state` / `rewind_local` paths avoid repeated ioctls and O(N²)
/// linear membership scans.
fn cached_msr_index_list(kvm: &kvm_ioctls::Kvm) -> Result<&'static [u32]> {
    static LIST: std::sync::OnceLock<Vec<u32>> = std::sync::OnceLock::new();
    if let Some(cached) = LIST.get() {
        return Ok(cached.as_slice());
    }
    let mut indices = kvm.get_msr_index_list()?.as_slice().to_vec();
    indices.sort_unstable();
    indices.dedup();
    Ok(LIST.get_or_init(|| indices).as_slice())
}

/// Same as [`msrs_to_restore`], using `binary_search` on a sorted `listed` slice.
fn msrs_to_restore_sorted(recorded: &[(u32, u64)], listed: &[u32]) -> Vec<(u32, u64)> {
    recorded
        .iter()
        .copied()
        .filter(|(index, data)| {
            listed.binary_search(index).is_ok()
                || !(*data == 0 || crate::state::host_only_msr(*index))
        })
        .collect()
}

/// The MSRs of `recorded`, a keyframe's, that a restore sets on a host
/// whose KVM lists `listed`. A keyframe holds every MSR the recording
/// host's KVM listed, and which those are depends on the host's CPU. One
/// this host's KVM does not list is left out when the keyframe holds it as
/// 0, the value a vCPU that never had it stands for, and when the guest
/// cannot read it at all ([`crate::state::host_only_msr`]). Any other
/// stays, for KVM to take or to refuse by name: the guest may have read
/// its value.
#[cfg(test)]
fn msrs_to_restore(recorded: &[(u32, u64)], listed: &[u32]) -> Vec<(u32, u64)> {
    recorded
        .iter()
        .copied()
        .filter(|(index, data)| {
            listed.contains(index) || !(*data == 0 || crate::state::host_only_msr(*index))
        })
        .collect()
}

/// Returns true if `CALLBACK_VECTOR` is already queued in the LAPIC IRR,
/// currently in service in the LAPIC ISR, or injected in `kvm_vcpu_events`.
/// Used on x86_64 snapshot restore to distinguish an unaccepted MSI (which
/// needs `virtio_irq_pending = true` retry) from an already-queued callback
/// (which must not be signaled twice).
fn lapic_callback_in_flight(lapic: &kvm_lapic_state, events: &kvm_vcpu_events) -> bool {
    let vec = crate::layout::CALLBACK_VECTOR;
    if events.interrupt.injected != 0 && events.interrupt.nr == vec as u8 {
        return true;
    }
    let reg_idx = (vec / 32) as usize;
    let mask = 1u32 << (vec % 32);
    let read_reg = |base: usize| -> u32 {
        let off = base + reg_idx * 0x10;
        u32::from_le_bytes([
            lapic.regs[off] as u8,
            lapic.regs[off + 1] as u8,
            lapic.regs[off + 2] as u8,
            lapic.regs[off + 3] as u8,
        ])
    };
    (read_reg(0x100) & mask) != 0 || (read_reg(0x200) & mask) != 0
}

#[cfg(test)]
pub(crate) mod tests {
    // Keyframe chains as restoring reads them, with no VM.
    use super::*;

    #[test]
    fn a_restore_leaves_out_msrs_only_the_recording_host_had() {
        // A keyframe from a Zen 4, whose KVM lists the PerfMonV2 controls,
        // restored where KVM lists neither them nor an MSR the keyframe
        // holds as 0: both are left out, as is an unlisted counter with a
        // value, which the VM never counts with, and unlisted host time.
        // What this host lists is set as recorded, zero or not. An
        // unlisted MSR with a value the guest could read stays, for KVM
        // to refuse by name.
        const PERFMON_V2_STATUS: u32 = 0xc000_0300;
        const PERF_CTL0: u32 = 0xc001_0000;
        const HYPERV_TSC_FREQUENCY: u32 = 0x4000_0022;
        const LSTAR: u32 = 0xc000_0082;
        const TSC_AUX: u32 = 0xc000_0103;
        const UNKNOWN_ZERO: u32 = 0x1234;
        const UNKNOWN_SET: u32 = 0x1235;
        let recorded = [
            (LSTAR, 0xffff_ffff_8100_0000),
            (TSC_AUX, 0),
            (PERFMON_V2_STATUS, 0),
            (PERF_CTL0, 0x43_00c2),
            (HYPERV_TSC_FREQUENCY, 3_294_861_576),
            (UNKNOWN_ZERO, 0),
            (UNKNOWN_SET, 7),
        ];
        let zen3 = [LSTAR, TSC_AUX];
        assert_eq!(
            msrs_to_restore(&recorded, &zen3),
            [
                (LSTAR, 0xffff_ffff_8100_0000),
                (TSC_AUX, 0),
                (UNKNOWN_SET, 7)
            ]
        );

        // On the recording host every MSR is listed, and all are set.
        let zen4: Vec<u32> = recorded.iter().map(|(index, _)| *index).collect();
        assert_eq!(msrs_to_restore(&recorded, &zen4), recorded);
    }

    /// A keyframe whose vCPU has `regs`, `msrs` and every other structure
    /// at KVM's zero value, for tests of what reads its state by name.
    pub(crate) fn with_cpu(regs: &kvm_regs, msrs: &[(u32, u64)]) -> Keyframe {
        Keyframe {
            cpu: CpuState {
                regs: pod(regs),
                sregs: pod(&kvm_sregs::default()),
                xsave: pod(&kvm_xsave::default()),
                xcrs: pod(&kvm_xcrs::default()),
                lapic: pod(&kvm_lapic_state::default()),
                msrs: msrs.to_vec(),
                events: pod(&kvm_vcpu_events::default()),
                debugregs: pod(&kvm_debugregs::default()),
                mp_state: pod(&kvm_mp_state::default()),
                nested_state: None,
            },
            ..Keyframe::default()
        }
    }

    /// A keyframe at `step` over the one at `parent`, listing `pages`.
    fn kf(step: u64, parent: Option<u64>, pages: &[(u32, u8)]) -> Keyframe {
        Keyframe {
            step,
            parent,
            pages: pages.iter().map(|&(i, h)| (i, [h; 32])).collect(),
            ..Keyframe::default()
        }
    }

    #[test]
    fn a_chain_restores_each_page_once_with_its_last_contents() {
        // A full keyframe and two over it that rewrite page 1 twice and page
        // 2 back to zero: page 1 is restored once, from the last keyframe,
        // page 2 not at all, since a new machine's memory is zero, and the
        // pages come in page order.
        let chain = [
            kf(10, None, &[(0, 1), (1, 2), (2, 3)]),
            kf(20, Some(10), &[(1, 4), (3, 5)]),
            kf(30, Some(20), &[(1, 6), (2, 0)]),
        ];
        let pages: Vec<(u32, u8)> = final_pages(&chain, 8)
            .unwrap()
            .into_iter()
            .map(|(i, h)| (i, h[0]))
            .collect();
        assert_eq!(pages, [(0, 1), (1, 6), (3, 5)]);
    }

    #[test]
    fn a_captured_xsave_area_marks_x87_and_sse_in_use() {
        // XSTATE_BV as each kind of CPU may report it with x87 and SSE at
        // their init values: a capture sets both bits whatever the header
        // said, and leaves AVX's bit and the registers as they were.
        for header in [0b000, 0b001, 0b010, 0b011, 0b100, 0b111] {
            let mut xsave = kvm_xsave::default();
            xsave.region[0] = 0x037f;
            xsave.region[XSTATE_BV_WORD] = header;
            let captured = x87_and_sse_in_use(xsave);
            assert_eq!(captured.region[XSTATE_BV_WORD], header | X87_AND_SSE);
            assert_eq!(captured.region[0], 0x037f);
        }
    }

    #[test]
    fn a_page_a_full_keyframe_leaves_out_restores_as_zero() {
        // A full keyframe of a four-page machine lists pages 0 and 2, as
        // one taken from the pages written since boot does when pages 1
        // and 3 were never touched. Restoring reads only the two listed
        // pages into zeroed memory, so the unlisted pages are zero, the
        // same as when the keyframe listed them as the zero page.
        let listed = [kf(10, None, &[(0, 1), (2, 3)])];
        let with_zeros = [kf(10, None, &[(0, 1), (1, 0), (2, 3), (3, 0)])];
        let pages: Vec<(u32, u8)> = final_pages(&listed, 4)
            .unwrap()
            .into_iter()
            .map(|(i, h)| (i, h[0]))
            .collect();
        assert_eq!(pages, [(0, 1), (2, 3)]);
        assert_eq!(
            final_pages(&with_zeros, 4).unwrap(),
            final_pages(&listed, 4).unwrap()
        );

        let mut ram = vec![0xffu8; 4 * PAGE_SIZE];
        let restored = final_pages(&listed, 4).unwrap();
        read_pages(&mut ram, &restored, &ByFirstByte).unwrap();
        for (page, fill) in [(0, 1), (2, 3)] {
            assert!(ram[page * PAGE_SIZE..(page + 1) * PAGE_SIZE] == vec![fill; PAGE_SIZE]);
        }
        // A new machine's memory is zero; here the unlisted pages keep
        // what was there, which restoring never reads.
        for page in [1, 3] {
            assert!(ram[page * PAGE_SIZE..(page + 1) * PAGE_SIZE] == vec![0xffu8; PAGE_SIZE]);
        }
    }

    /// A page store whose every page is its hash's first byte repeated.
    struct ByFirstByte;

    impl Pages for ByFirstByte {
        fn put_all(&mut self, _pages: &[&[u8]]) -> Result<Vec<[u8; 32]>> {
            bail!("only gets")
        }
        fn get(&self, hash: &[u8; 32], out: &mut [u8]) -> Result<()> {
            out.fill(hash[0]);
            Ok(())
        }
    }

    #[test]
    fn a_page_past_the_machines_memory_is_refused() {
        // A keyframe naming page 8 of an eight-page machine does not restore.
        let chain = [kf(10, None, &[(8, 1)])];
        assert!(final_pages(&chain, 8).is_err());
    }

    /// A page store that names each page by its first byte and notes how
    /// many pages each put held.
    #[derive(Default)]
    struct Batches(Vec<usize>);

    impl Pages for Batches {
        fn put_all(&mut self, pages: &[&[u8]]) -> Result<Vec<[u8; 32]>> {
            self.0.push(pages.len());
            Ok(pages
                .iter()
                .map(|page| match page[0] {
                    0 => ZERO_PAGE,
                    b => [b; 32],
                })
                .collect())
        }
        fn get(&self, _hash: &[u8; 32], _out: &mut [u8]) -> Result<()> {
            bail!("only puts")
        }
    }

    #[test]
    fn a_keyframe_puts_its_pages_a_bounded_batch_at_a_time() {
        // A full keyframe of a machine more than two batches large, every
        // third page not zero: the store is handed at most PUT_AT_ONCE
        // pages a time, so what a keyframe holds besides the pages stays
        // small however large the machine, and the keyframe lists every
        // page that is not zero, in order. A delta lists its zero pages
        // too, since each overwrote a page that was not zero.
        let count = 2 * PUT_AT_ONCE + 5;
        let mut ram = vec![0u8; count * PAGE_SIZE];
        for i in (0..count).step_by(3) {
            ram[i * PAGE_SIZE] = 1 + (i % 250) as u8;
        }
        let indices: Vec<usize> = (0..count).collect();

        let mut store = Batches::default();
        let stored = put_pages(&mut store, &ram, &indices, None).unwrap();
        assert_eq!(store.0, vec![PUT_AT_ONCE, PUT_AT_ONCE, 5]);
        let expected: Vec<(u32, [u8; 32])> = (0..count)
            .step_by(3)
            .map(|i| (i as u32, [1 + (i % 250) as u8; 32]))
            .collect();
        assert_eq!(stored, expected);

        let delta = put_pages(&mut Batches::default(), &ram, &[1, 3], Some(256)).unwrap();
        assert_eq!(delta, vec![(1, ZERO_PAGE), (3, [4; 32])]);
    }

    #[test]
    fn lapic_callback_in_flight_checks_irr_isr_and_injected_events() {
        let vec = crate::layout::CALLBACK_VECTOR;
        let reg_idx = (vec / 32) as usize;
        let bit = 1u32 << (vec % 32);
        let blank_lapic = kvm_lapic_state::default();
        let blank_events = kvm_vcpu_events::default();
        assert!(!lapic_callback_in_flight(&blank_lapic, &blank_events));

        let mut irr_lapic = kvm_lapic_state::default();
        let irr_off = 0x200 + reg_idx * 0x10;
        for (i, b) in bit.to_le_bytes().into_iter().enumerate() {
            irr_lapic.regs[irr_off + i] = b as _;
        }
        assert!(lapic_callback_in_flight(&irr_lapic, &blank_events));

        let mut isr_lapic = kvm_lapic_state::default();
        let isr_off = 0x100 + reg_idx * 0x10;
        for (i, b) in bit.to_le_bytes().into_iter().enumerate() {
            isr_lapic.regs[isr_off + i] = b as _;
        }
        assert!(lapic_callback_in_flight(&isr_lapic, &blank_events));

        let mut injected = kvm_vcpu_events::default();
        injected.interrupt.injected = 1;
        injected.interrupt.nr = vec as u8;
        assert!(lapic_callback_in_flight(&blank_lapic, &injected));

        injected.interrupt.nr = (vec as u8).wrapping_sub(1);
        assert!(!lapic_callback_in_flight(&blank_lapic, &injected));
    }
}

#[cfg(test)]
thread_local! {
    static INJECT_SVME_RE_ENABLE_FAIL_MASK: std::cell::Cell<u8> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
fn take_inject_svme_re_enable_failure() -> bool {
    INJECT_SVME_RE_ENABLE_FAIL_MASK.with(|cell| {
        let mask = cell.get();
        cell.set(mask >> 1);
        (mask & 1) != 0
    })
}

/// Fault-injection guard for testing `EFER.SVME` re-enable failures in
/// `apply_state_with_shared`. Each bit in `mask` (LSB first) fails the
/// corresponding SVME readback check on the current thread; the guard clears
/// any remaining bits on drop.
#[cfg(test)]
pub(crate) struct SvmeReEnableFailGuard;

#[cfg(test)]
impl SvmeReEnableFailGuard {
    pub(crate) fn arm(mask: u8) -> Self {
        INJECT_SVME_RE_ENABLE_FAIL_MASK.with(|cell| cell.set(mask));
        Self
    }
}

#[cfg(test)]
impl Drop for SvmeReEnableFailGuard {
    fn drop(&mut self) {
        INJECT_SVME_RE_ENABLE_FAIL_MASK.with(|cell| cell.set(0));
    }
}
