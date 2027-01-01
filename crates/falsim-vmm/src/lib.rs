//! A deterministic virtual machine monitor on KVM.
//!
//! One vCPU runs a Linux guest built with the Falsim platform patch.
//! Each port or MMIO exit is a step. With preemption, an interrupt in
//! user space is also a step. The monitor computes the interrupt position
//! from the branch count and guest deadline on every run.
//! [`Machine::run`] reports each guest record to an [`Observer`] with
//! the step the record arrived on.

pub mod affinity;
#[cfg(target_arch = "aarch64")]
pub mod arm64;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub mod boot;
pub mod checkpoint;
pub mod cluster;
pub mod gdb_regs;
pub mod threads;
pub mod tracepoint;
pub mod control;
pub mod coverage;
pub mod source_fs;
pub mod syscall_names;
pub mod virtio_blk;
pub mod virtio_console;
pub mod virtio_fs;
pub mod virtio_gpu;
pub mod virtio_input;
pub mod virtio_mmio;
pub mod virtio_net;
pub mod virtio_rng;
pub mod virtio_vsock;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub mod cpu;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub mod debug;
pub mod disk;
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
pub mod hvf;
pub mod interrupt;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub mod kvm;
#[cfg(target_os = "linux")]
mod kvm_dirty;
#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
pub mod kvm_arm64;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub mod layout;
pub mod memory;
pub mod net;
#[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
mod no_preempt;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub mod pmu;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod preempt;
pub mod profile_stats;
pub mod pv;
pub mod ro_block;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod shadow;
mod skid;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub mod snapshot;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub mod state;
mod watchdog;

pub use skid::Skid;

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
pub use hvf::machine::{Machine, extras_for};
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
pub use hvf::{boot, cpu, debug, kvm, layout, pmu, snapshot, state};

#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
pub use kvm_arm64::machine::{Machine, extras_for};
#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
pub use kvm_arm64::{boot, cpu, debug, kvm, layout, pmu, snapshot, state};

#[cfg(test)]
mod test_alloc;

use std::path::PathBuf;

use anyhow::{Context, Result, bail};
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
use kvm_bindings::{
    KVM_MEM_LOG_DIRTY_PAGES, KVM_MEM_READONLY, kvm_msi, kvm_userspace_memory_region,
};
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
use kvm_ioctls::{Kvm, VcpuExit, VcpuFd, VmFd};

pub use interrupt::Interrupter;

/// Whether a host process with id `pid` is alive.
pub fn process_alive(pid: u32) -> bool {
    #[cfg(target_os = "linux")]
    {
        std::path::Path::new("/proc").join(pid.to_string()).exists()
    }
    #[cfg(not(target_os = "linux"))]
    {
        let Ok(pid) = libc::pid_t::try_from(pid) else {
            return false;
        };
        if pid <= 0 {
            return false;
        }
        // SAFETY: signal 0 tests process existence without delivering a signal.
        let rc = unsafe { libc::kill(pid, 0) };
        rc == 0 || std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
    }
}

/// Atomically exchanges two directories on the same filesystem so concurrent
/// readers never observe a missing destination directory during replacement.
pub fn exchange_dirs_atomic(a: &std::path::Path, b: &std::path::Path) -> std::io::Result<()> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    let ca = CString::new(a.as_os_str().as_bytes())
        .map_err(|_| std::io::Error::from(std::io::ErrorKind::InvalidInput))?;
    let cb = CString::new(b.as_os_str().as_bytes())
        .map_err(|_| std::io::Error::from(std::io::ErrorKind::InvalidInput))?;

    #[cfg(target_os = "macos")]
    {
        const RENAME_SWAP: libc::c_uint = 0x0000_0002;
        // SAFETY: `ca` and `cb` are NUL-terminated paths valid for the call.
        let rc = unsafe {
            libc::renameatx_np(
                libc::AT_FDCWD,
                ca.as_ptr(),
                libc::AT_FDCWD,
                cb.as_ptr(),
                RENAME_SWAP,
            )
        };
        if rc == 0 {
            Ok(())
        } else {
            Err(std::io::Error::last_os_error())
        }
    }
    #[cfg(target_os = "linux")]
    {
        const RENAME_EXCHANGE: libc::c_uint = 2;
        // SAFETY: `ca` and `cb` are NUL-terminated paths valid for the call.
        let rc = unsafe {
            libc::syscall(
                libc::SYS_renameat2,
                libc::AT_FDCWD,
                ca.as_ptr(),
                libc::AT_FDCWD,
                cb.as_ptr(),
                RENAME_EXCHANGE,
            )
        };
        if rc == 0 {
            Ok(())
        } else {
            Err(std::io::Error::last_os_error())
        }
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = (ca, cb);
        Err(std::io::Error::from_raw_os_error(libc::ENOSYS))
    }
}

/// Returns the host's `CLOCK_MONOTONIC` reading in nanoseconds so parent and
/// child processes can share one absolute wall-clock deadline across IPC.
pub fn monotonic_now_ns() -> u64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `ts` is a valid writable `libc::timespec`.
    let rc = unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
    debug_assert_eq!(rc, 0, "clock_gettime(CLOCK_MONOTONIC) failed");
    (ts.tv_sec.max(0) as u64)
        .saturating_mul(1_000_000_000)
        .saturating_add(ts.tv_nsec.max(0) as u64)
}

/// Number of guest RAM pages for a machine configured with `mem_bytes` of RAM,
/// matching [`Machine::create`] and [`Machine::restore`].
pub fn ram_pages_for_mem_bytes(mem_bytes: u64) -> Result<usize> {
    if !((64 << 20)..=MEM_MAX).contains(&mem_bytes) {
        bail!(
            "VM memory must be between 64 MiB and {} MiB",
            MEM_MAX >> 20
        );
    }
    let span = ram_span(mem_bytes);
    #[cfg(target_arch = "aarch64")]
    let ram_len = usize::try_from(span)
        .ok()
        .and_then(|n| n.checked_next_multiple_of(layout::HOST_PAGE_SIZE))
        .context("guest RAM size overflow")?;
    #[cfg(not(target_arch = "aarch64"))]
    let ram_len = usize::try_from(span).context("guest RAM size overflow")?;
    Ok(ram_len / PAGE_SIZE)
}
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
use layout::*;
#[cfg(target_arch = "aarch64")]
use layout::{MEM_MAX, PAGE_SIZE, RAM_BASE, ram_span};
use memory::Mapping;
use pv::{Clock, GuestExit, Schedule};
pub use falsim_trace::machine::{
    ClockSource, CounterEvent, CpuModel, Extras, NetDeviceConfig, Preemption,
};
pub use watchdog::{Deadline, LateLimit};

/// The memory slots of guest RAM below and above the MMIO hole, and of the
/// input image.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
const SLOT_RAM: u32 = 0;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
const SLOT_PMEM: u32 = 1;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
const SLOT_EXTRAS: u32 = 2;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
const SLOT_RAM_HIGH: u32 = 3;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
const SLOT_RAM_TAIL: u32 = 4;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
const SLOT_DAX_BASE: u32 = 8;
/// A slot that exists only while [`shadow::ShadowPages::forget`] runs.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
const SLOT_SCRATCH: u32 = 5;
/// Non-dirty-logged slot for the write-only SanCov edge counter arena in
/// legacy (non-`virtio-fs`) runs with `config.coverage == true`.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
const SLOT_COV_COUNTERS: u32 = 6;
/// The slot of the first store layer; layer `i` is in slot `SLOT_LAYERS + i`.
/// Placed above the maximum number of dynamic `virtio-fs` DAX memslots
/// (`SLOT_DAX_BASE + virtio_fs::MAX_DAX_SLOT_SEGMENTS`).
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
const SLOT_LAYERS: u32 = 256;

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
const _: () =
    assert!((SLOT_DAX_BASE as usize) + virtio_fs::MAX_DAX_SLOT_SEGMENTS <= SLOT_LAYERS as usize);

/// One active KVM memslot mapping a contiguous segment of the `virtio-fs` DAX
/// coverage window `[gpa, gpa + len)` to canonical backing offset `foffset`
/// inside the coverage region.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[derive(Clone, Copy, Debug)]
pub(crate) struct KvmDaxSlot {
    pub slot: u32,
    pub gpa: u64,
    pub foffset: u64,
    pub len: u64,
    /// True for control-header segments (`foffset < COUNTERS_OFFSET`), false
    /// for write-only SanCov counter segments mapped without dirty logging.
    pub dirty_log: bool,
}

/// The KVM slots of guest RAM of span `span` ([`ram_span`]), as (slot,
/// (start, length)) pairs, without the high slot when it is empty.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn ram_slots(span: usize) -> impl Iterator<Item = (u32, (u64, u64))> {
    [SLOT_RAM, SLOT_RAM_HIGH]
        .into_iter()
        .zip(ram_parts(span as u64))
        .filter(|&(_, (_, len))| len > 0)
}

/// Builds the static dirty-logged KVM RAM slots for `span`, carving out
/// `carve_out` (either the full `virtio-fs` DAX coverage window or, in
/// non-VirtIO runs, the non-dirty-logged SanCov counter range).
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn build_static_ram_slots(
    span: usize,
    carve_out: Option<std::ops::Range<u64>>,
) -> Vec<(u32, u64, u64)> {
    let mut out = Vec::new();
    for (slot, (start, len)) in ram_slots(span) {
        if let Some(ref hole) = carve_out {
            let span_end = start + len;
            if hole.start >= start && hole.end <= span_end && hole.start < hole.end {
                if hole.start > start {
                    out.push((slot, start, hole.start - start));
                }
                if hole.end < span_end {
                    out.push((SLOT_RAM_TAIL, hole.end, span_end - hole.end));
                }
                continue;
            }
        }
        out.push((slot, start, len));
    }
    out
}

/// Validates and applies a complete set of `virtio-fs` DAX window mappings to
/// x86_64 KVM memslots. Preserves accumulated dirty bits across remaps and
/// rolls back to `prev_mappings` if any KVM ioctl fails.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[allow(
    clippy::too_many_arguments,
    reason = "splits borrows of Machine fields while virtio_fs is mutably borrowed"
)]
pub(crate) fn apply_kvm_dax_mappings(
    vm: &VmFd,
    dax_slots: &mut Vec<KvmDaxSlot>,
    dirty_log: DirtyLog,
    initially_set: bool,
    monitor_dirty_pages: &mut std::collections::BTreeSet<usize>,
    checkpoints_since: &mut std::collections::BTreeSet<u32>,
    cov: coverage::CoverageInfo,
    ram_host_addr: u64,
    ram_len: usize,
    prev_mappings: &std::collections::BTreeMap<u64, virtio_fs::DaxMapping>,
    mappings: &std::collections::BTreeMap<u64, virtio_fs::DaxMapping>,
) -> Result<()> {
    let cov_size = u64::from(cov.size);
    let align = PAGE_SIZE as u64;
    if !cov.addr.is_multiple_of(align)
        || !cov_size.is_multiple_of(align)
        || cov
            .addr
            .checked_add(cov_size)
            .is_none_or(|end| end > ram_len as u64)
    {
        bail!(
            "coverage region {:#x}+{cov_size:#x} is unaligned or exceeds RAM ({ram_len:#x})",
            cov.addr
        );
    }
    virtio_fs::validate_dax_mappings(cov_size, mappings, align)?;
    virtio_fs::validate_dax_mappings(cov_size, prev_mappings, align)?;

    // Preserve dirty bits on each current DAX slot immediately after reading
    // so a failure on a later slot never discards an earlier slot's bits (#8004).
    if dirty_log == DirtyLog::On && !dax_slots.is_empty() {
        for ds in dax_slots.iter() {
            if !ds.dirty_log {
                continue;
            }
            let dirty = vm
                .get_dirty_log(ds.slot, ds.len as usize)
                .context("reading the virtio-fs DAX dirty log")?;
            let first = ((cov.addr + ds.foffset) / PAGE_SIZE as u64) as usize;
            for i in 0..ds.len as usize / PAGE_SIZE {
                if dirty[i / 64] & (1 << (i % 64)) != 0 {
                    let p = first + i;
                    monitor_dirty_pages.insert(p);
                    checkpoints_since.insert(p as u32);
                }
            }
        }
    }

    let delete_slots = |slots: &[KvmDaxSlot]| {
        for ds in slots {
            // SAFETY: deleting a previously registered KVM memslot by setting memory_size = 0.
            let _ = unsafe {
                vm.set_user_memory_region(kvm_userspace_memory_region {
                    slot: ds.slot,
                    flags: 0,
                    guest_phys_addr: ds.gpa,
                    memory_size: 0,
                    userspace_addr: 0,
                })
            };
        }
    };

    let install_segs = |segs: &[virtio_fs::DaxSlotSegment]| -> Result<Vec<KvmDaxSlot>> {
        let mut installed = Vec::with_capacity(segs.len());
        for (i, seg) in segs.iter().enumerate() {
            let slot = SLOT_DAX_BASE + i as u32;
            let gpa = cov.addr + seg.moffset;
            let host_off = cov.addr + seg.foffset;
            let userspace_addr = ram_host_addr
                .checked_add(host_off)
                .ok_or_else(|| anyhow::anyhow!("DAX host address overflow"))?;
            let flags = if seg.dirty_log {
                dirty_log.slot_flags()
            } else {
                0
            };
            // SAFETY: `dev.ram` outlives `vm`, and `host_off + seg.len <= ram_len`
            // was verified above.
            if let Err(err) = unsafe {
                vm.set_user_memory_region(kvm_userspace_memory_region {
                    slot,
                    flags,
                    guest_phys_addr: gpa,
                    memory_size: seg.len,
                    userspace_addr,
                })
            } {
                delete_slots(&installed);
                return Err(err).context("installing KVM virtio-fs DAX memslot");
            }
            if dirty_log == DirtyLog::On && seg.dirty_log && initially_set {
                // Best-effort clear of INITIALLY_SET bits on a freshly installed
                // DAX slot; leaving it conservatively dirty on error is sound
                // and never tears down live or rolled-back DAX slots (#8003).
                let _ = kvm_dirty::clear_slot_all_dirty(vm, slot, seg.len as usize, PAGE_SIZE);
            }
            installed.push(KvmDaxSlot {
                slot,
                gpa,
                foffset: seg.foffset,
                len: seg.len,
                dirty_log: seg.dirty_log,
            });
        }
        Ok(installed)
    };

    delete_slots(dax_slots);
    let new_segs = virtio_fs::dax_slot_segments_for(cov_size, mappings, align);
    match install_segs(&new_segs) {
        Ok(installed) => {
            *dax_slots = installed;
            Ok(())
        }
        Err(err) => {
            let prev_segs = virtio_fs::dax_slot_segments_for(cov_size, prev_mappings, align);
            if let Ok(restored) = install_segs(&prev_segs) {
                *dax_slots = restored;
            } else {
                dax_slots.clear();
            }
            Err(err)
        }
    }
}

/// Where KVM places the TSS the vCPU needs for real-mode emulation. Any
/// three pages the guest never uses; this is the address other monitors use.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
const TSS_ADDRESS: usize = 0xfffb_d000;

/// The persistent memory region is sized in 2 MiB steps, which is what the
/// kernel's memory hotplug code expects of it.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
const PMEM_ALIGN: usize = 2 << 20;

/// Returns a deterministic BLAKE3 fingerprint of the host CPU feature profile
/// exposed to `CpuModel::Host` guests, so persistent warm-root snapshots built
/// with `--cpu host` are never reused across incompatible host CPUs (#3010).
pub fn host_cpu_fingerprint() -> Result<[u8; 32]> {
    let mut h = blake3::Hasher::new();
    h.update(b"falsim-host-cpu-v1");
    h.update(std::env::consts::OS.as_bytes());
    h.update(&[0]);
    h.update(std::env::consts::ARCH.as_bytes());
    h.update(&[0]);

    let mut got_identity = false;

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        if let Ok(kvm) = kvm::open()
            && let Ok(cpuid) = cpu::cpuid(&kvm, CpuModel::Host, cpu::Nested::No)
            && !cpuid.as_slice().is_empty()
        {
            let hash_cpuid = |hasher: &mut blake3::Hasher, table: &kvm_bindings::CpuId| {
                for e in table.as_slice() {
                    hasher.update(&e.function.to_le_bytes());
                    hasher.update(&e.index.to_le_bytes());
                    hasher.update(&e.flags.to_le_bytes());
                    hasher.update(&e.eax.to_le_bytes());
                    hasher.update(&e.ebx.to_le_bytes());
                    hasher.update(&e.ecx.to_le_bytes());
                    hasher.update(&e.edx.to_le_bytes());
                }
            };
            h.update(b"kvm-cpuid");
            hash_cpuid(&mut h, &cpuid);
            if let Ok(nested) = cpu::cpuid(&kvm, CpuModel::Host, cpu::Nested::NEW) {
                h.update(b"kvm-cpuid-nested");
                hash_cpuid(&mut h, &nested);
            }
            return Ok(*h.finalize().as_bytes());
        }
        h.update(b"proc-cpuinfo");
        if let Ok(info) = std::fs::read_to_string("/proc/cpuinfo") {
            let mut saw_flags = false;
            for line in info.lines() {
                let key = line.split(':').next().unwrap_or("").trim();
                if matches!(
                    key,
                    "vendor_id" | "cpu family" | "model" | "model name" | "stepping" | "flags"
                ) {
                    h.update(line.as_bytes());
                    h.update(b"\n");
                    if key == "flags" {
                        saw_flags = true;
                        break;
                    }
                }
            }
            if saw_flags {
                got_identity = true;
            }
        }
    }

    #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
    {
        h.update(b"linux-arm64");
        if let Ok(midr) =
            std::fs::read_to_string("/sys/devices/system/cpu/cpu0/regs/identification/midr_el1")
        {
            let trimmed = midr.trim();
            if !trimmed.is_empty() {
                h.update(b"midr:");
                h.update(trimmed.as_bytes());
                h.update(b"\n");
                got_identity = true;
            }
        }
        if let Ok(info) = std::fs::read_to_string("/proc/cpuinfo") {
            let mut matched = 0usize;
            for line in info.lines() {
                let key = line.split(':').next().unwrap_or("").trim();
                if matches!(
                    key,
                    "Features"
                        | "CPU implementer"
                        | "CPU architecture"
                        | "CPU variant"
                        | "CPU part"
                        | "CPU revision"
                ) {
                    h.update(line.as_bytes());
                    h.update(b"\n");
                    matched += 1;
                    if key == "CPU revision" {
                        break;
                    }
                }
            }
            if matched > 0 {
                got_identity = true;
            }
        }
    }

    #[cfg(target_os = "macos")]
    {
        h.update(b"macos-sysctl");
        for name in [
            c"machdep.cpu.brand_string",
            c"hw.cputype",
            c"hw.cpusubtype",
            c"hw.cpufamily",
            c"hw.cpusubfamily",
            c"hw.optional.arm.FEAT_LSE",
            c"hw.optional.arm.FEAT_AES",
            c"hw.optional.arm.FEAT_SHA256",
            c"hw.optional.arm.FEAT_SHA512",
            c"hw.optional.arm.FEAT_CRC32",
            c"hw.optional.arm.FEAT_FP16",
            c"hw.optional.arm.FEAT_DotProd",
            c"hw.optional.arm.FEAT_FHM",
            c"hw.optional.arm.FEAT_RDM",
            c"hw.optional.arm.FEAT_BF16",
            c"hw.optional.arm.FEAT_I8MM",
            c"hw.optional.arm.FEAT_BTI",
        ] {
            let mut buf = [0u8; 256];
            let mut len = buf.len();
            // SAFETY: `name` is a valid NUL-terminated C string and `buf` is a
            // valid writable buffer of length `len`.
            let rc = unsafe {
                libc::sysctlbyname(
                    name.as_ptr(),
                    buf.as_mut_ptr().cast(),
                    &mut len,
                    std::ptr::null_mut(),
                    0,
                )
            };
            h.update(name.to_bytes());
            if rc == 0 {
                let n = len.min(buf.len());
                h.update(&[1]);
                h.update(&buf[..n]);
                if n > 0 {
                    got_identity = true;
                }
            } else {
                h.update(&[0]);
            }
        }
    }

    if !got_identity {
        bail!("unable to determine host CPU feature profile for CpuModel::Host cache key");
    }
    Ok(*h.finalize().as_bytes())
}

/// Whether a run on this host reserves the extras slot. The slot ends past
/// what a CPU with 36 physical address bits reaches, such as an Ivy Bridge
/// or a VM shown 36 bits, and KVM refuses a memory slot there.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub fn extras_for(cpu: CpuModel) -> Result<Extras> {
    let kvm = kvm::open()?;
    extras_for_bits(cpu, cpu::address_bits(&kvm)?)
}

/// The extras slot for `cpu` on a host whose CPU reaches `bits` physical
/// address bits. The host model goes without the slot where the host
/// cannot reach the slot. The fixed models, v3 and v3-compat, promise the
/// guest the same machine on every host, slot included, so a narrower host
/// refuses them.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn extras_for_bits(cpu: CpuModel, bits: u32) -> Result<Extras> {
    if bits >= EXTRAS_ADDRESS_BITS {
        return Ok(Extras::Reserved);
    }
    match cpu {
        CpuModel::Host => Ok(Extras::Absent),
        CpuModel::V3 | CpuModel::V3Compat => bail!(
            "this CPU reaches {bits} physical address bits, where the x86-64-v3 model needs \
             {EXTRAS_ADDRESS_BITS}; run with --cpu host"
        ),
    }
}

/// Fails, saying where the run replays, when a recorded run reserves the
/// extras slot and this host's CPU reaches only `bits` physical address
/// bits, short of the slot.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn recorded_slot_fits(bits: u32) -> Result<()> {
    if bits >= EXTRAS_ADDRESS_BITS {
        return Ok(());
    }
    bail!(
        "this run reserves the extras slot, which needs {EXTRAS_ADDRESS_BITS} physical address \
         bits, and this CPU reaches {bits}; replay it on a host whose CPU reaches \
         {EXTRAS_ADDRESS_BITS}. Recording it again here with --cpu host makes a different run, \
         without the slot"
    )
}

/// Paravirtual framebuffer (`/dev/fb0`) configuration for deterministic
/// desktop screencasts.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct FramebufferConfig {
    pub width: u32,
    pub height: u32,
}

impl Default for FramebufferConfig {
    fn default() -> FramebufferConfig {
        FramebufferConfig {
            width: pv::FB_DEFAULT_WIDTH,
            height: pv::FB_DEFAULT_HEIGHT,
        }
    }
}

/// Geometry and guest physical address of an active paravirtual framebuffer
/// published by the guest kernel (`XRGB8888`, 32 bpp little-endian = `bgr0`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct FramebufferInfo {
    pub addr: u64,
    pub width: u32,
    pub height: u32,
    pub stride: u32,
    pub size: u32,
}

/// Computes the deterministic reserved top-of-RAM layout for a paravirtual
/// `simple-framebuffer` region: `(FramebufferInfo, ram_offset, alloc_size)`.
pub(crate) fn framebuffer_layout(
    ram_base: u64,
    ram_len: u64,
    fb: FramebufferConfig,
) -> Result<(FramebufferInfo, u64, u64)> {
    let width = fb.width.clamp(64, 1920);
    let height = fb.height.clamp(64, 1080);
    let stride = width
        .checked_mul(4)
        .context("framebuffer stride overflow")?;
    let size = stride
        .checked_mul(height)
        .context("framebuffer byte size overflow")?;
    let alloc_size = (size as u64).next_multiple_of(2 << 20);
    if alloc_size > pv::FB_SIZE_MAX as u64 {
        bail!(
            "framebuffer {width}x{height} ({alloc_size} bytes) exceeds {} MiB limit",
            pv::FB_SIZE_MAX >> 20
        );
    }
    let fb_offset = ram_len
        .checked_sub(alloc_size)
        .filter(|&off| off >= 32 << 20)
        .with_context(|| {
            format!(
                "guest RAM ({} MiB) is too small to reserve {} MiB framebuffer",
                ram_len >> 20,
                alloc_size >> 20
            )
        })?;
    let info = FramebufferInfo {
        addr: ram_base + fb_offset,
        width,
        height,
        stride,
        size,
    };
    Ok((info, fb_offset, alloc_size))
}

/// What the monitor keeps at the top of guest RAM, out of the kernel's
/// memory map: the framebuffer highest, then the coverage region below it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct TopOfRam {
    /// Where the RAM the kernel may use ends, as an offset into RAM: below
    /// everything reserved.
    pub usable_end: u64,
    /// The framebuffer, its offset into RAM and the bytes reserved for it.
    pub fb: Option<(FramebufferInfo, u64, u64)>,
    /// The coverage region and its offset into RAM.
    pub coverage: Option<(coverage::CoverageInfo, u64)>,
}

/// Lays out [`TopOfRam`] for RAM at `ram_base` whose top the kernel could
/// use ends `top` bytes in: the low RAM below the MMIO hole on x86-64, all
/// of it on arm64.
pub(crate) fn top_of_ram(
    ram_base: u64,
    top: u64,
    fb: Option<FramebufferConfig>,
    coverage: bool,
    virtio_devices: bool,
) -> Result<TopOfRam> {
    let fb = fb.map(|fb| framebuffer_layout(ram_base, top, fb)).transpose()?;
    let below_fb = fb.map_or(top, |(_, off, _)| off);
    let coverage = if coverage {
        // 2 MiB aligned when `virtio_devices` is enabled so virtio-fs DAX
        // (`FUSE_DAX_SZ = 2 MiB`) aligns cleanly; legacy pre-VirtIO runs keep
        // 64 KiB alignment so their memory map stays byte-for-byte identical.
        let align = if virtio_devices { 2 << 20 } else { 64 << 10 };
        let off = below_fb
            .checked_sub(coverage::REGION_SIZE)
            .map(|off| off & !(align - 1))
            .filter(|&off| off >= 32 << 20)
            .with_context(|| {
                format!(
                    "guest RAM ({} MiB) is too small to reserve the coverage region",
                    top >> 20
                )
            })?;
        let info = coverage::CoverageInfo {
            addr: ram_base + off,
            size: coverage::REGION_SIZE as u32,
        };
        Some((info, off))
    } else {
        None
    };
    Ok(TopOfRam {
        usable_end: coverage.map_or(below_fb, |(_, off)| off),
        fb,
        coverage,
    })
}

/// Returns the 4 KiB guest page index range (relative to `RAM_BASE`) of the
/// write-only SanCov edge counter arena for `config`, or `None` when
/// `config.coverage` is disabled. Shares [`top_of_ram`] as single authority
/// with [`Machine::create`] so replay comparisons ignore legacy stored counter
/// pages without drifting from the VMM layout.
pub fn coverage_counter_page_range_for_config(
    config: &Config,
) -> Result<Option<std::ops::Range<usize>>> {
    if !config.coverage {
        return Ok(None);
    }
    let ram_pages = ram_pages_for_mem_bytes(config.mem_bytes)?;
    let ram_len = (ram_pages as u64) * (PAGE_SIZE as u64);
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    let top_limit = ram_len.min(RAM_MAX);
    #[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
    let top_limit = ram_len;
    let top = top_of_ram(
        RAM_BASE,
        top_limit,
        config.fb,
        config.coverage,
        config.virtio_devices,
    )?;
    Ok(top
        .coverage
        .and_then(|(info, _)| info.counter_page_range(RAM_BASE)))
}

/// The physical address bits a fixed x86 CPU model shows a new `nested_kvm`
/// guest. An inner VM's memory map has to fit in them, and a VMM puts device
/// memory past its RAM: Firecracker from 512 GiB, which takes 40. Every AMD
/// CPU with x86-64-v3 has 43, also with memory encryption on.
pub const X86_NESTED_PHYS_BITS: u8 = 43;

/// Everything that determines a run. Two machines built from equal configs
/// run identically.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct Config {
    pub kernel: PathBuf,
    pub initrd: Vec<u8>,
    pub image: Option<PathBuf>,
    /// Images of more store paths, which the guest sees as persistent
    /// memory after the image, one device each, in order. Only with an
    /// image.
    pub layers: Vec<PathBuf>,
    pub mem_bytes: u64,
    pub cmdline: String,
    pub seed: [u8; 32],
    /// The guest's wall clock at boot, in seconds since the Unix epoch.
    pub epoch: u64,
    /// Nanoseconds of virtual time per exit.
    pub quantum: u64,
    /// Where to ask the guest to reschedule; see [`pv::Schedule`].
    pub schedule: Schedule,
    /// The CPU the guest is shown.
    pub cpu: CpuModel,
    /// What moves virtual time besides exits and idling.
    pub clock: ClockSource,
    /// Where a guest that computes without exits can be interrupted.
    pub preemption: Preemption,
    /// Whether the machine reserves the extras slot (layout::EXTRAS_START).
    pub extras: Extras,
    /// Optional paravirtual Ethernet NIC for multi-node cluster runs.
    pub net: Option<NetDeviceConfig>,
    /// Optional paravirtual framebuffer (`/dev/fb0`) for deterministic video capture.
    #[serde(default)]
    pub fb: Option<FramebufferConfig>,
    /// Optional crash-consistent paravirtual disk (`/dev/rwd0`) size in MiB.
    #[serde(default)]
    pub disk_mib: Option<u64>,
    /// Optional read-only raw base image file backing `/dev/rwd0` (CoW overlay
    /// writes land in an unlinked spill file without modifying the base image).
    #[serde(default)]
    pub disk_image: Option<PathBuf>,
    /// Optional expected BLAKE3 content hash of `disk_image`, verified against
    /// the exact open file descriptor attached to the guest.
    #[serde(default)]
    pub disk_image_hash: Option<[u8; 32]>,
    /// Optional host directory for unlinked virtual disk CoW backing files
    /// (avoids Linux RAM-backed `/tmp` `tmpfs` for multi-GiB disks).
    #[serde(default)]
    pub disk_dir: Option<PathBuf>,
    /// Advertise the `virtio-blk` MMIO slot at boot time even when the backing
    /// [`disk::VirtualDisk`] is attached externally via [`Machine::set_disk`]
    /// (e.g. by [`cluster::Cluster`], which strips `disk_mib`/`disk_image`
    /// before calling [`Machine::boot`] to reuse an already-open disk).
    #[serde(default)]
    pub disk_attached: bool,
    #[serde(default)]
    pub sources: Option<source_fs::SourceConfig>,
    /// Enable nested hardware virtualization (EL2 + GICv3 on Apple Silicon HVF /
    /// ARM64 KVM, or VMX/SVM on x86_64 KVM) so the guest can expose `/dev/kvm`.
    #[serde(default)]
    pub nested_kvm: bool,
    /// The physical address bits a fixed x86 CPU model shows a `nested_kvm`
    /// guest: [`X86_NESTED_PHYS_BITS`] in a new run. `None` in one recorded
    /// when it showed them as few as any other guest.
    #[serde(default)]
    pub x86_nested_phys_bits: Option<u8>,
    /// Reserve the coverage region (`/dev/falsim-cov`, see [`coverage`]) at
    /// the top of RAM. Left out of a config made before it existed, so such
    /// a run keeps the memory map it was recorded with.
    #[serde(default)]
    pub coverage: bool,
    /// Expose standard VirtIO-MMIO devices (`virtio-fs`, `virtio-vsock`,
    /// `virtio-net`, `virtio-gpu`, `virtio-input`) and align coverage to 2 MiB.
    /// Defaults to `false` so pre-VirtIO recordings replay with their original
    /// cmdline, FDT, memory layout, and PV device dispatch.
    #[serde(default)]
    pub virtio_devices: bool,
    /// Expose v2 VirtIO-MMIO devices (`virtio-blk`, `virtio-console`,
    /// `virtio-rng`) alongside `virtio_devices`. Defaults to `false` so
    /// pre-v2 VirtIO recordings replay with their original device topology.
    #[serde(default)]
    pub virtio_devices_v2: bool,
    /// Negotiate cluster exits-clock fast-path hints (`clock_stride` and
    /// buffered `FALSIM_IO_SWITCH`) with capable guests during `PORT_SETUP`.
    /// Defaults to `false` so legacy recordings preserve their exact shared
    /// page layout and exit sequence on replay.
    #[serde(default)]
    pub fast_cluster_exits: bool,
    /// Advertise VirtIO fast-path offloads and ring features (`EVENT_IDX`,
    /// `INDIRECT_DESC`, `CSUM`/`GUEST_CSUM`, `HOST_TSO4`/`GUEST_TSO4`,
    /// `MRG_RXBUF`) on `virtio-net` and `virtio-blk`. Defaults to `false` so
    /// legacy recordings replay with their original feature negotiation.
    #[serde(default)]
    pub virtio_fast_path: bool,
    /// Reuse a per-node post-boot pre-mount snapshot on `FaultKind::Restart`
    /// instead of cold-booting Linux from entry point 0. Defaults to `false`
    /// so legacy recordings replay with their original cold-boot restarts.
    #[serde(default)]
    pub fast_restart: bool,
    /// Deterministic guest kernel scheduler and wakeup-order perturbation rate
    /// in parts per million (`0..=1_000_000`; `0` disables all perturbation
    /// and preserves exact legacy shared-page bytes).
    #[serde(default)]
    pub sched_fuzz_ppm: u32,
    /// Optional explicit initial 64-bit PRNG seed for pre-`PORT_SETUP`
    /// negotiation (used by cluster boot, cold restart, and pre-setup restore
    /// so every lifecycle path stages the exact deterministic seed before VM
    /// publication). When `None`, derived from `seed` and `schedule.seed`.
    #[serde(default)]
    pub sched_fuzz_seed: Option<u64>,
    /// Optional read-only block-backed root filesystem path or `nbd+unix://`
    /// URI exposed via the dedicated read-only root `virtio-blk` device
    /// (`VIRTIO_BLK_F_RO`, serial `"falsim-root"`). Mutually exclusive with
    /// `image` (`/dev/pmem0`).
    #[serde(default)]
    pub root_blk: Option<PathBuf>,
    /// Optional immutable content identity (e.g. CladeFS snapshot digest or
    /// `"sha256:..."`) pinned for `root_blk` so cluster IDs, warm-root cache
    /// keys, and reproducers verify identity without scanning every byte of a
    /// lazily-paged backing.
    #[serde(default)]
    pub root_blk_hash: Option<String>,
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
impl Config {
    /// The virtualization the guest's CPU shows.
    fn nested(&self) -> cpu::Nested {
        if self.nested_kvm {
            cpu::Nested::Yes {
                phys_bits: self.x86_nested_phys_bits,
            }
        } else {
            cpu::Nested::No
        }
    }
}

/// Whether KVM logs the pages the guest writes, which keyframes and
/// checkpoints read to list the pages that changed. Logging makes KVM map
/// the guest's RAM in 4 KiB pages, so a run that takes neither keyframes
/// nor checkpoints runs faster without the log, in 2 MiB pages. Fixed
/// preemption always enables the log for rollback.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum DirtyLog {
    On,
    Off,
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
impl DirtyLog {
    /// The RAM slot's KVM flags.
    fn slot_flags(self) -> u32 {
        match self {
            DirtyLog::On => KVM_MEM_LOG_DIRTY_PAGES,
            DirtyLog::Off => 0,
        }
    }
}

/// Whether a step adds the per-exit quantum: an exit does, a step the
/// monitor forced at the timer's branch count does not.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[derive(Clone, Copy, PartialEq, Eq)]
enum Quantum {
    Add,
    Skip,
}

/// Virtual time per retired conditional branch: about one nanosecond, what
/// current cores average.
pub const PS_PER_BRANCH: u64 = 1000;

/// The guest's work so far, when virtual time follows it.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub(crate) struct Work {
    counter: pmu::Counter,
    overflow: pmu::Overflow,
    /// Branches counted before the counter was opened, from a keyframe.
    base: u64,
    /// The branch count at the last step.
    pub(crate) total: u64,
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
impl Work {
    fn open(event: CounterEvent, base: u64) -> Result<Work> {
        Ok(Work {
            counter: pmu::Counter::open(event, pmu::Modes::UserOnly)?,
            overflow: pmu::Overflow::open(event, pmu::Modes::UserOnly)?,
            base,
            total: base,
        })
    }

    fn count(&self) -> Result<u64> {
        Ok(self.base + self.counter.read()?)
    }

    /// Branches since the last step.
    fn advance(&mut self) -> Result<u64> {
        let now = self.count()?;
        let delta = now - self.total;
        self.total = now;
        Ok(delta)
    }
}

/// Why a run stopped.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum Stop {
    /// The guest stopped the machine itself.
    Guest(GuestExit),
    /// The vCPU triple faulted.
    TripleFault,
    /// The guest went idle with no timer armed: nothing will ever wake it.
    Stalled,
    /// The wall-clock deadline passed first, and where the guest was then.
    /// Unlike the others this depends on the host, not the guest: a faster
    /// one may have finished.
    TimedOut(Stall),
}

/// Where a guest was when its run reached its time limit.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Stall {
    /// The instruction the vCPU was at.
    pub rip: u64,
    /// Whether that was user code or the kernel's.
    pub mode: CpuMode,
    /// How long the guest had gone without an exit: long for a guest
    /// computing without system calls, short for one still making them.
    pub since_exit: std::time::Duration,
}

/// The privilege the vCPU was running at.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum CpuMode {
    User,
    Kernel,
}

/// The privilege level of user code, in the code segment's DPL.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
const USER_DPL: u8 = 3;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// The requested step was reached; the machine can run on from here.
    Paused,
    /// An [`Interrupter`] stopped the machine between two instructions,
    /// short of any exit: no step was taken and nothing recorded, and the
    /// guest runs on from exactly there.
    Interrupted,
    Stopped(Stop),
    /// A debugged machine hit a breakpoint or finished a single step
    /// (debug.rs); it can run on from here.
    Debug(debug::DebugStop),
    /// In cluster mode, the guest went idle (executed `PORT_IDLE`) and is
    /// waiting for either its local timer or an incoming network frame.
    Idle,
    /// In cluster mode, the guest transmitted one or more Ethernet frames
    /// ready to be routed by the virtual switch.
    TxReady,
}

/// Receives what the guest reports, with the step it arrived on.
pub trait Observer {
    /// One record written to the event port, header included.
    fn record(&mut self, _step: u64, _record: &[u8]) {}
    /// One byte written to the early serial console.
    fn serial(&mut self, _step: u64, _byte: u8) {}
    /// Whether to stop at the step just taken, short of the step the run
    /// was asked to reach: the observer has seen enough, as a replay that
    /// went another way has. The machine pauses there and can run on.
    fn stop(&self) -> bool {
        false
    }
    /// Whether this observer records full trace batches (`FALSIM_EV_IO` and
    /// `FALSIM_EV_SWITCH` batches, plus non-mark/non-console events). When
    /// `false` (such as in-memory exploration), the monitor still clears
    /// `falsim_shared.io_head`/`io_lost` so guest RAM stays bit-for-bit
    /// identical to recorded runs, while skipping host-side trace encoding.
    fn wants_trace_records(&self) -> bool {
        true
    }
}

/// An observer that ignores everything.
#[derive(Debug)]
pub struct Ignore;
impl Observer for Ignore {
    fn wants_trace_records(&self) -> bool {
        false
    }
}

/// Where a forked machine's console input comes from: a person at a
/// terminal, typing into a shell inside the VM. A machine with an input
/// waits for it in real time whenever the VM goes idle, up to the next
/// timer, so the VM's clock keeps pace with the person rather than racing
/// ahead to the next timer. Recordings have no input.
pub trait Input: Send {
    /// Bytes to type into the VM, waiting at most `timeout` for them, or
    /// for as long as it takes when None. Empty when none came, and, with
    /// no timeout, when none ever will.
    fn wait(&mut self, timeout: Option<std::time::Duration>) -> Vec<u8>;
}

/// How often, in steps, a busy VM's input is checked without waiting, so
/// that typing reaches a shell that is running something.
pub(crate) const INPUT_POLL_STEPS: u64 = 4096;

/// Device state: everything the monitor keeps besides KVM's own.
pub(crate) struct Devices {
    pub ram: Mapping,
    pub clock: Clock,
    pub schedule: Schedule,
    pub shared: Option<u64>,
    pub epoch: u64,
    pub step: u64,
    pub stop: Option<Stop>,
    /// An inspection request waiting for the VM's APIC to take it.
    pub inspect: bool,
    /// The guest said nothing is runnable with no timer armed, so nothing
    /// wakes it unless an interrupt is sent before it runs again. Decided
    /// on the way back into the guest, since a fork paused at the idle
    /// exit may still get a request.
    pub idle: bool,
    /// The console's input, when a person is typing into the VM.
    pub input: Option<Box<dyn Input>>,
    /// Typed bytes not yet given to the VM.
    pub typed: std::collections::VecDeque<u8>,
    /// Input placed in the shared page whose interrupt the VM's APIC has
    /// not yet taken.
    pub input_sent: bool,
    /// True while `virtio-console` has an unacknowledged interrupt (e.g.
    /// RX bytes pushed into the virtqueue whose IRQ/SPI has not yet been
    /// handled by the guest). Prevents `PORT_IDLE` from blocking on more
    /// input or stalling the VM before the guest drains the pending RX IRQ.
    pub virtio_console_pending: bool,
    /// The step of the exit that last armed the timer, since this machine
    /// was booted or restored: a schedule's late timer at a step changes
    /// the run only if that step armed one.
    pub timer_armed_at: Option<u64>,
    /// What turns the guest's read and write records into trace records,
    /// once a guest kernel that buffers them has set up.
    pub io: Option<falsim_trace::io_records::Encoder>,
    /// What turns the guest's switch records into batches in the trace,
    /// once a guest kernel that makes them has set up.
    pub switches: Option<falsim_trace::switches::Encoder>,
    /// Scratch space reused for guest records emitted through the port.
    pub(crate) record_buffer: Vec<u8>,
    /// Whether the record buffer holds an event the guest emitted on
    /// this step, which is written once the step has moved the clock.
    pub(crate) event_pending: bool,
    /// Scratch space reused for an event's record with the clock stamped
    /// in, as the trace holds it.
    pub(crate) event_buffer: Vec<u8>,
    /// Paravirtual Ethernet NIC configuration, if attached.
    pub net_config: Option<NetDeviceConfig>,
    /// Paravirtual framebuffer geometry + guest physical address, if attached.
    pub fb_region: Option<FramebufferInfo>,
    /// The coverage region, if the machine reserves one.
    pub cov_region: Option<coverage::CoverageInfo>,
    /// Optional crash-consistent paravirtual block device (`/dev/rwd0`).
    pub disk: Option<std::sync::Arc<std::sync::Mutex<disk::VirtualDisk>>>,
    /// Guest physical address of `falsim_net_rx` (published at setup).
    pub net_rx_ring: Option<u64>,
    /// Slot count of `falsim_net_rx` (published at setup).
    pub net_rx_slots: u32,
    /// Outbound Ethernet frames written by the guest via `PORT_NET_TX`,
    /// paired with the guest virtual timestamp (`clock.now`) after the TX
    /// exit's step completed.
    pub tx_queue: std::collections::VecDeque<(u64, Vec<u8>)>,
    /// Frame written via `PORT_NET_TX` on the current step, awaiting stamping
    /// with `clock.now` once `after_step` finishes (just like `event_pending`).
    pub tx_pending: Option<Vec<u8>>,
    /// When true, `PORT_IDLE` yields `Outcome::Idle` (or skips to an earlier
    /// local timer within the safe lookahead horizon) and `PORT_NET_TX`
    /// buffers timestamped frames for the multi-VM cluster coordinator.
    pub cluster_mode: bool,
    /// An RX frame was placed in guest RAM whose MSI was not yet accepted.
    pub net_rx_pending: bool,
    /// Whether dirty-page logging is enabled on this machine; when false,
    /// `monitor_dirty_pages` stays empty instead of retaining repeated writes.
    pub dirty_log_enabled: bool,
    /// Pages written directly by the monitor (outside guest execution, such
    /// as `net_rx_ring` slots) since the last `dirty_pages()` drain, so
    /// checkpoints and keyframes capture them even though the hypervisor dirty
    /// log only tracks guest writes.
    pub monitor_dirty_pages: std::collections::BTreeSet<usize>,
    /// Pages dirtied (by guest or monitor) since the last committed keyframe
    /// or full restore, kept separate from `monitor_dirty_pages` so taking or
    /// rewinding an in-memory checkpoint never inflates subsequent checkpoint
    /// or rewind dirty sets while still keeping delta keyframes complete.
    pub keyframe_dirty_pages: checkpoint::PageBitmap,
    /// True when `virtio-blk` owns the attached disk, suppressing legacy
    /// `SHARED_BLK_ENABLED` advertisement during `PORT_SETUP`.
    pub virtio_blk_enabled: bool,
    /// True when this VM runs under [`ClockSource::Exits`]; paired with
    /// `cluster_mode` and `fast_cluster_exits` during `PORT_SETUP` to negotiate
    /// deterministic clock striding and buffered switch records in `falsim_shared`.
    pub clock_is_exits: bool,
    /// True when this recording/config opts into negotiated cluster exit
    /// fast-path hints (`clock_stride`, buffered `FALSIM_IO_SWITCH`,
    /// shared-page timer arming, and buffered trace events).
    pub fast_cluster_exits: bool,
    /// True when this recording/config opts into VirtIO fast paths
    /// (`TRACE_FLAG_FAST_VIRTIO` PIO notify + shared-page VirtIO ISR).
    pub virtio_fast_path: bool,
    /// True when ARM64 deferred IRQ polling (`TRACE_FLAG_DEFERRED_IRQ`) was
    /// negotiated with the guest during `PORT_SETUP` (or restored from a
    /// keyframe). When true, the monitor defers asserting IRQ lines while
    /// `DAIF.I == 1` and raises them synchronously on `HVC_IRQ_POLL`.
    pub deferred_irq: bool,
    /// True when `TRACE_FLAG_FAST_VIRTIO` was negotiated with the guest during
    /// `PORT_SETUP` (or restored from a keyframe).
    pub fast_virtio: bool,
    /// True when `TRACE_FLAG_SHARED_TIMER` was negotiated with the guest during
    /// `PORT_SETUP` (or restored from a keyframe).
    pub shared_timer: bool,
    /// Configured guest kernel schedule-fuzz rate (`0..=1_000_000`),
    /// negotiated via `TRACE_FLAG_SCHED_FUZZ` during `PORT_SETUP`.
    pub sched_fuzz_ppm: u32,
    /// Initial deterministic 64-bit PRNG seed written into
    /// `SHARED_SCHED_FUZZ_SEED` when `TRACE_FLAG_SCHED_FUZZ` is negotiated.
    pub sched_fuzz_seed: u64,
    /// True when `TRACE_FLAG_SCHED_FUZZ` was negotiated with the guest during
    /// `PORT_SETUP` (or restored from a keyframe/checkpoint).
    pub sched_fuzz: bool,
    /// A fast VirtIO shared-page interrupt was written whose callback IRQ was
    /// not yet accepted; retried in `after_step`.
    pub virtio_irq_pending: bool,
    /// True when software conditional-branch counting (`falsim-swcount`) drives
    /// virtual time (`ClockSource::Branches(SoftwareConditionalBranches)`).
    pub swcount_enabled: bool,
    /// Guest physical address of `struct falsim_swcount_page` published by the
    /// ARM64 guest kernel at `PORT_SETUP` (resolved lazily after restore).
    pub swcount_buf: Option<u64>,
    /// Last `target_branches` written into `swcount_buf`, avoiding redundant
    /// RAM writes and dirty-page marks when the target has not changed.
    pub swcount_target_written: u64,
    /// Set if an unrecoverable rollback failure left vCPU/device state
    /// inconsistent with RAM; blocks all subsequent execution or capture (#3021).
    pub poisoned: Option<String>,
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub struct Machine {
    pub(crate) kvm: Kvm,
    pub(crate) vm: VmFd,
    pub(crate) vcpu: VcpuFd,
    pub(crate) dev: Devices,
    /// The image, then each layer, as persistent memory.
    pub(crate) pmem: Vec<Mapping>,
    /// The extras slot's memory, when the machine reserves one.
    pub(crate) extras: Option<Mapping>,
    pub(crate) config: Config,
    /// Whether KVM logs the guest's writes; see [`DirtyLog`].
    pub(crate) dirty_log: DirtyLog,
    /// Negotiated `KVM_CAP_MANUAL_DIRTY_LOG_PROTECT2` capabilities on `vm`.
    pub(crate) manual_dirty_log: kvm_dirty::ManualDirtyLogCaps,
    /// Exits counted by port and guest instruction pointer, when profiling.
    pub profile: Option<std::collections::HashMap<(u16, u64), u64>>,
    /// An experiment: a guest-mode performance counter read at every exit,
    /// and a hash of every value read.
    pub pmu: Option<(pmu::Counter, u64)>,
    /// The guest's work, when virtual time follows it. Opened lazily on the
    /// thread that runs the vCPU, which is the thread a counter counts.
    pub(crate) work: Option<Work>,
    preempt: preempt::State,
    /// The branch count to resume from, set by a restore.
    pub(crate) work_base: u64,
    /// What a debugger has asked for, while one is attached (debug.rs).
    pub(crate) debugging: Option<debug::Debugging>,
    /// int3 the debugger had written into memory (debug.rs).
    pub(crate) int3s: debug::Int3s,
    /// When to stop the machine, however far it has got.
    pub(crate) deadline: Option<Deadline>,
    /// When the guest last exited, while a deadline is watched: how long it
    /// has gone without one says whether it is stuck computing.
    pub(crate) last_exit: std::time::Instant,
    /// Where the machine's memory started: boot, or the keyframes it was
    /// restored from, for rewinding to a checkpoint (checkpoint.rs).
    pub(crate) origin: Origin,
    /// The checkpoints a debugger keeps to rewind to (checkpoint.rs).
    pub(crate) checkpoints: checkpoint::Checkpoints,
    /// The branch count a debugger asked the machine to stop at, and how
    /// close the machine is to it (debug.rs).
    pub(crate) branch_stop: Option<debug::BranchStop>,
    /// Where a single step across the kernel's boundary ends, into it at a
    /// `syscall` or out of it at its return to user space, trapped in a
    /// debug register (debug.rs).
    pub(crate) crossing: Option<debug::Crossing>,
    /// The kernel's exception entry, trapped in a free debug register for
    /// a single step whose instruction may fault or meet an interrupt
    /// (debug.rs).
    pub(crate) exception_trap: Option<debug::Crossing>,
    /// The pc the last single step began at (debug.rs).
    pub(crate) stepped_from: u64,
    /// The stub instructions the last single step ran unstepped
    /// (debug.rs).
    pub(crate) skipped: Vec<u64>,
    /// What an [`Interrupter`] of this machine shares with it
    /// (interrupt.rs).
    pub(crate) interrupt: std::sync::Arc<interrupt::Shared>,
    pub(crate) virtio_fs: Option<virtio_fs::VirtioFs>,
    pub(crate) virtio_vsock: Option<virtio_vsock::VirtioVsock>,
    pub(crate) virtio_net: Option<virtio_net::VirtioNet>,
    pub(crate) virtio_gpu: Option<virtio_gpu::VirtioGpu>,
    pub(crate) virtio_input_ptr: Option<virtio_input::VirtioInput>,
    pub(crate) virtio_input_kbd: Option<virtio_input::VirtioInput>,
    pub(crate) virtio_blk: Option<virtio_blk::VirtioBlk>,
    pub(crate) virtio_root_blk: Option<virtio_blk::VirtioBlk>,
    pub(crate) root_blk_backing: Option<std::sync::Arc<dyn ro_block::ReadOnlyBlock>>,
    pub(crate) virtio_console: Option<virtio_console::VirtioConsole>,
    pub(crate) virtio_rng: Option<virtio_rng::VirtioRng>,
    pub(crate) static_ram_slots: Vec<(u32, u64, u64)>,
    pub(crate) dax_slots: Vec<KvmDaxSlot>,
    /// Canonical non-nested `kvm_nested_state` header captured at `Machine::create`
    /// when `config.nested_kvm` is enabled; applied at the start of `apply_state`
    /// so in-place restores always leave VMXON / L2 guest mode before writing
    /// L1 registers and capability MSRs.
    pub(crate) blank_nested_state: Option<kvm_bindings::nested::KvmNestedStateBuffer>,
    /// With `config.nested_kvm`, what keeps KVM's page tables for the inner
    /// VMs true to the guest's memory.
    pub(crate) shadow: Option<shadow::ShadowPages>,
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
impl Drop for Machine {
    /// Forgets the vCPU's kvm_run page before the vCPU, and the page with
    /// it, goes, so an interrupter that outlives the machine writes
    /// nothing there, and the machine among the process's.
    fn drop(&mut self) {
        self.interrupt.forget();
    }
}

/// Where a machine's memory started.
pub(crate) enum Origin {
    /// Boot wrote the kernel, its command line and page tables into it;
    /// `checkpoints.boot_written` records the bitmap of pages boot wrote.
    Boot,
    /// Keyframes held its pages: each non-zero page's number and the hash
    /// of its contents, in page order.
    Restored(Vec<(u32, [u8; 32])>),
}

/// The machine's configuration and how far it has run; its devices and
/// memory are the guest's whole state.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
impl std::fmt::Debug for Machine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Machine")
            .field("config", &self.config)
            .field("step", &self.dev.step)
            .finish_non_exhaustive()
    }
}

/// Linux UAPI `struct kvm_nested_state` header size in bytes (128).
pub const X86_NESTED_STATE_HDR_LEN: usize = 128;

/// Linux UAPI `kvm_nested_state` size with one 4 KiB VMCS12/VMCB12 page (`128 + 4096 = 4224`).
pub const X86_NESTED_STATE_VMCS12_LEN: usize = 128 + 4096;

/// Maximum Linux UAPI `kvm_nested_state` payload size (`128 + 8192 = 8320` bytes
/// for VMX vmcs12 + shadow_vmcs12; SVM is `128 + 4096 = 4224`).
pub const X86_NESTED_STATE_MAX_LEN: usize = 8320;

const KVM_STATE_NESTED_FORMAT_VMX: u16 = 0;
const KVM_STATE_NESTED_FORMAT_SVM: u16 = 1;
const KVM_STATE_NESTED_GUEST_MODE: u16 = 0x0001;
const KVM_STATE_NESTED_RUN_PENDING: u16 = 0x0002;
const KVM_STATE_NESTED_EVMCS: u16 = 0x0004;
const KVM_STATE_NESTED_MTF_PENDING: u16 = 0x0008;
const KVM_STATE_NESTED_GIF_SET: u16 = 0x0100;

const VMX_NESTED_KNOWN_FLAGS: u16 = KVM_STATE_NESTED_GUEST_MODE
    | KVM_STATE_NESTED_RUN_PENDING
    | KVM_STATE_NESTED_EVMCS
    | KVM_STATE_NESTED_MTF_PENDING;
const SVM_NESTED_KNOWN_FLAGS: u16 =
    KVM_STATE_NESTED_GUEST_MODE | KVM_STATE_NESTED_RUN_PENDING | KVM_STATE_NESTED_GIF_SET;

/// Validates an x86_64 `kvm_nested_state` byte slice (shared across restore
/// paths, cluster keyframe decoding, and `falsim gc`).
pub fn validate_x86_nested_state(bytes: &[u8]) -> Result<()> {
    if bytes.len() < X86_NESTED_STATE_HDR_LEN || bytes.len() > X86_NESTED_STATE_MAX_LEN {
        bail!(
            "invalid x86 nested KVM state length {} (expected {}..={})",
            bytes.len(),
            X86_NESTED_STATE_HDR_LEN,
            X86_NESTED_STATE_MAX_LEN
        );
    }
    let flags = u16::from_le_bytes(bytes[0..2].try_into().expect("two bytes"));
    let format = u16::from_le_bytes(bytes[2..4].try_into().expect("two bytes"));
    let size = u32::from_le_bytes(bytes[4..8].try_into().expect("four bytes")) as usize;
    if size != bytes.len() {
        bail!(
            "x86 nested KVM state header size ({size}) does not match byte length ({})",
            bytes.len()
        );
    }
    let in_guest_mode = (flags & KVM_STATE_NESTED_GUEST_MODE) != 0;
    match format {
        KVM_STATE_NESTED_FORMAT_VMX => {
            if (flags & !VMX_NESTED_KNOWN_FLAGS) != 0 {
                bail!("invalid VMX nested KVM state flags {flags:#x}");
            }
            if !matches!(
                size,
                X86_NESTED_STATE_HDR_LEN | X86_NESTED_STATE_VMCS12_LEN | X86_NESTED_STATE_MAX_LEN
            ) {
                bail!(
                    "invalid VMX nested KVM state size {size} (expected {}, {}, or {})",
                    X86_NESTED_STATE_HDR_LEN,
                    X86_NESTED_STATE_VMCS12_LEN,
                    X86_NESTED_STATE_MAX_LEN
                );
            }
            if in_guest_mode && size < X86_NESTED_STATE_VMCS12_LEN {
                bail!(
                    "VMX nested KVM state sets GUEST_MODE without vmcs12 payload (size {size})"
                );
            }
        }
        KVM_STATE_NESTED_FORMAT_SVM => {
            if (flags & !SVM_NESTED_KNOWN_FLAGS) != 0 {
                bail!("invalid SVM nested KVM state flags {flags:#x}");
            }
            let expected_size = if in_guest_mode {
                X86_NESTED_STATE_VMCS12_LEN
            } else {
                X86_NESTED_STATE_HDR_LEN
            };
            if size != expected_size {
                bail!(
                    "invalid SVM nested KVM state size {size} for flags {flags:#x} (expected {expected_size})"
                );
            }
        }
        _ => {
            bail!("invalid x86 nested KVM state format {format} (expected 0=VMX or 1=SVM)");
        }
    }
    Ok(())
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
const _: () = {
    assert!(size_of::<kvm_bindings::kvm_nested_state>() == X86_NESTED_STATE_HDR_LEN);
    assert!(
        size_of::<kvm_bindings::nested::KvmNestedStateBuffer>() == X86_NESTED_STATE_MAX_LEN
    );
};

/// Where one attempt at running the guest pauses, whichever comes first.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[derive(Clone, Copy, Debug)]
pub(crate) struct Bounds {
    /// At this step.
    pub(crate) step: Option<u64>,
    /// At the first step whose virtual time is this many nanoseconds.
    pub(crate) now: Option<u64>,
    /// Whether an idle cluster node may jump to a timer before `now`
    /// instead of pausing.
    pub(crate) allow_idle_skip: bool,
    /// At the first step past this many guest branches, or at a console
    /// poll, so a live retry can move its restart point.
    pub(crate) refresh: Option<u64>,
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
impl Bounds {
    /// No bound but a step, if any.
    pub(crate) fn step(step: Option<u64>) -> Bounds {
        Bounds {
            step,
            now: None,
            allow_idle_skip: false,
            refresh: None,
        }
    }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
impl Machine {
    /// Creates the VM with its memory and devices, but no guest state:
    /// either [`Machine::boot`] or a snapshot restore supplies that.
    pub(crate) fn create(config: &Config, dirty_log: DirtyLog) -> Result<Machine> {
        Self::create_with_image(config, dirty_log, None)
    }

    pub(crate) fn create_with_image(
        config: &Config,
        dirty_log: DirtyLog,
        image: Option<&memory::RamImage>,
    ) -> Result<Machine> {
        if config.clock == ClockSource::Branches(CounterEvent::SoftwareConditionalBranches) {
            bail!("software branch counting is only supported on ARM64 guests");
        }
        preempt::validate(config)?;
        // A live preemption retry must be able to undo guest writes.
        let dirty_log = match config.preemption {
            Preemption::FixedV1 => DirtyLog::On,
            Preemption::AtExits => dirty_log,
        };
        if config.mem_bytes > MEM_MAX || config.mem_bytes < (64 << 20) {
            bail!("VM memory must be between 64 MiB and {} MiB", MEM_MAX >> 20);
        }

        let kvm = kvm::open()?;
        let vm = kvm.create_vm().context("creating the VM")?;
        vm.set_tss_address(TSS_ADDRESS)?;
        vm.create_irq_chip()
            .context("creating the in-kernel interrupt controller")?;
        kvm::turn_off_counters(&vm)?;
        if config.nested_kvm {
            kvm::turn_off_pause_exits(&vm)?;
        }
        let manual_dirty_log = kvm_dirty::enable_manual_dirty_log_protect(&vm);

        // The mapping is indexed by guest physical address, so it spans the
        // MMIO hole too when the RAM goes above it (`ram_span`). The guest
        // never touches the hole, so it costs no host memory.
        let ram = Mapping::for_machine(ram_span(config.mem_bytes) as usize, image)?;
        // Huge pages speed up `DirtyLog::Off` runs where KVM maps RAM in 2 MiB
        // pages. Under `DirtyLog::On`, KVM splits RAM to 4 KiB anyway, while
        // `MADV_HUGEPAGE` under Linux's default `defrag=madvise` forces
        // synchronous direct memory compaction on anonymous faults.
        if dirty_log == DirtyLog::Off {
            let _advice = ram.prefer_huge_pages();
        }
        let top = top_of_ram(
            RAM_BASE,
            (ram.len() as u64).min(RAM_MAX),
            config.fb,
            config.coverage,
            config.virtio_devices,
        )?;
        let dax_cov = if config.virtio_devices {
            top.coverage.map(|(info, _)| info)
        } else {
            None
        };
        let static_cov_counters = if dax_cov.is_none() {
            top.coverage.and_then(|(info, _)| info.counter_gpa_range())
        } else {
            None
        };
        let carve_out = dax_cov
            .map(|c| c.addr..c.addr + u64::from(c.size))
            .or_else(|| static_cov_counters.clone());
        let static_ram_slots = build_static_ram_slots(ram.len(), carve_out);
        for &(slot, start, len) in &static_ram_slots {
            // SAFETY: the mapping outlives the VM (both live in Machine, and
            // the VM is dropped first), nothing else maps this range, and
            // `start + len` is inside the mapping.
            unsafe {
                vm.set_user_memory_region(kvm_userspace_memory_region {
                    slot,
                    flags: dirty_log.slot_flags(),
                    guest_phys_addr: start,
                    memory_size: len,
                    userspace_addr: ram.host_addr() + start,
                })?;
            }
            if dirty_log == DirtyLog::On && manual_dirty_log.initially_set {
                kvm_dirty::clear_slot_all_dirty(&vm, slot, len as usize, PAGE_SIZE)?;
            }
        }
        if let Some(counters) = static_cov_counters {
            // SAFETY: `ram` outlives `vm`, and `counters` was carved out of
            // `static_ram_slots` above so nothing else maps this GPA range.
            unsafe {
                vm.set_user_memory_region(kvm_userspace_memory_region {
                    slot: SLOT_COV_COUNTERS,
                    flags: 0,
                    guest_phys_addr: counters.start,
                    memory_size: counters.end - counters.start,
                    userspace_addr: ram.host_addr() + counters.start,
                })?;
            }
        }
        let mut dax_slots = Vec::new();
        if let Some(cov) = dax_cov {
            let empty = std::collections::BTreeMap::new();
            let mut scratch_dirty = std::collections::BTreeSet::new();
            let mut scratch_since = std::collections::BTreeSet::new();
            apply_kvm_dax_mappings(
                &vm,
                &mut dax_slots,
                dirty_log,
                manual_dirty_log.initially_set,
                &mut scratch_dirty,
                &mut scratch_since,
                cov,
                ram.host_addr(),
                ram.len(),
                &empty,
                &empty,
            )?;
        }

        if config.image.is_none() && !config.layers.is_empty() {
            bail!("store layers need an image");
        }
        let pmem = config
            .image
            .iter()
            .chain(&config.layers)
            .map(|path| Mapping::file(path, PMEM_ALIGN))
            .collect::<Result<Vec<_>>>()?;
        let lens: Vec<u64> = pmem.iter().map(|m| m.len() as u64).collect();
        let starts = pmem_starts(ram.len() as u64, &lens);
        for (i, (image, &start)) in pmem.iter().zip(&starts).enumerate() {
            if start + image.len() as u64 > EXTRAS_START {
                bail!("the image and its layers do not fit below the extras slot");
            }
            let slot = if i == 0 {
                SLOT_PMEM
            } else {
                SLOT_LAYERS + i as u32 - 1
            };
            // SAFETY: as above; the slot is read-only, so guest writes
            // arrive as MMIO exits instead of reaching the file.
            unsafe {
                vm.set_user_memory_region(kvm_userspace_memory_region {
                    slot,
                    flags: KVM_MEM_READONLY,
                    guest_phys_addr: start,
                    memory_size: image.len() as u64,
                    userspace_addr: image.host_addr(),
                })?;
            }
        }

        // The extras slot, empty: anonymous memory reads as zeros and costs
        // nothing until a fork maps an image over it.
        let extras = match config.extras {
            Extras::Absent => None,
            Extras::Reserved => {
                // A run recorded where the CPU reaches the slot, replayed
                // where the CPU does not: name the address bits, where KVM
                // would fail with a bare EINVAL.
                recorded_slot_fits(cpu::address_bits(&kvm)?)?;
                let slot = Mapping::anonymous(EXTRAS_LEN as usize)?;
                // SAFETY: the mapping outlives the VM; the slot is read-only.
                unsafe {
                    vm.set_user_memory_region(kvm_userspace_memory_region {
                        slot: SLOT_EXTRAS,
                        flags: KVM_MEM_READONLY,
                        guest_phys_addr: EXTRAS_START,
                        memory_size: slot.len() as u64,
                        userspace_addr: slot.host_addr(),
                    })?;
                }
                Some(slot)
            }
        };

        if config.nested_kvm {
            let max_nested = kvm.check_extension_int(kvm_ioctls::Cap::NestedState);
            if max_nested <= 0 {
                bail!(
                    "nested KVM on x86_64 requires host KVM_CAP_NESTED_STATE support \
                     (enable kvm_intel.nested=1 or kvm_amd.nested=1)"
                );
            }
            if max_nested as usize > X86_NESTED_STATE_MAX_LEN {
                bail!(
                    "host KVM nested state size ({max_nested}) exceeds supported maximum ({X86_NESTED_STATE_MAX_LEN})"
                );
            }
        }
        let mut vcpu = vm.create_vcpu(0).context("creating the vCPU")?;
        let cpuid = cpu::cpuid(&kvm, config.cpu, config.nested())?;
        vcpu.set_cpuid2(&cpuid)?;
        cpu::setup_capability_msrs(&kvm, &vcpu, cpuid.as_slice())?;
        let blank_nested_state = if config.nested_kvm {
            let mut buf = kvm_bindings::nested::KvmNestedStateBuffer::empty();
            vcpu.nested_state(&mut buf)
                .context("capturing initial non-nested KVM state")?;
            let size = buf.size as usize;
            if size != X86_NESTED_STATE_HDR_LEN {
                bail!(
                    "new vCPU returned unexpected initial nested state size {size} \
                     (expected {X86_NESTED_STATE_HDR_LEN})"
                );
            }
            // SAFETY: `KvmNestedStateBuffer` is a plain C layout initialized by KVM.
            let raw = unsafe { std::slice::from_raw_parts((&raw const buf).cast::<u8>(), size) };
            validate_x86_nested_state(raw)?;
            // Preserve KVM's exact non-nested header (on AMD SVM, GIF_SET=0x100
            // is required when EFER.SVME=0 on Linux <= 6.18; on Intel VMX,
            // vmxon_pa and vmcs12_pa are INVALID_GPA and flags=0).
            Some(buf)
        } else {
            None
        };
        let shadow = config
            .nested_kvm
            .then(|| shadow::ShadowPages::new(&vm, &cpuid))
            .transpose()?;
        let immediate_exit = std::ptr::addr_of_mut!(vcpu.get_kvm_run().immediate_exit);
        let virtio_fs = config
            .virtio_devices
            .then_some(())
            .and(top.coverage)
            .map(|(info, _)| {
                virtio_fs::VirtioFs::new(info.addr, u64::from(info.size)).with_sources(config)
            });
        let virtio_vsock = config
            .virtio_devices
            .then(virtio_vsock::VirtioVsock::default);
        let virtio_net = config
            .virtio_devices
            .then_some(())
            .and(config.net)
            .map(|n| virtio_net::VirtioNet::with_fast_path(n.mac, config.virtio_fast_path));
        let virtio_gpu = config
            .virtio_devices
            .then_some(())
            .and(top.fb)
            .map(|(info, _, _)| virtio_gpu::VirtioGpu::new(info.width, info.height));
        let virtio_input_ptr = (config.virtio_devices && config.fb.is_some())
            .then(|| virtio_input::VirtioInput::new(virtio_input::VirtioInputKind::Pointer));
        let virtio_input_kbd = (config.virtio_devices && config.fb.is_some())
            .then(|| virtio_input::VirtioInput::new(virtio_input::VirtioInputKind::Keyboard));
        let disk = disk::VirtualDisk::from_config(
            config.disk_mib,
            config.disk_image.as_deref(),
            config.disk_image_hash,
            config.disk_dir.as_deref(),
        )?
        .map(|d| std::sync::Arc::new(std::sync::Mutex::new(d)));
        let virtio_v2 = config.virtio_devices && config.virtio_devices_v2;
        let has_disk_slot = disk.is_some() || config.disk_attached;
        let virtio_blk = if virtio_v2 && has_disk_slot {
            let cap = disk
                .as_ref()
                .and_then(|d| d.lock().ok().map(|g| g.capacity_bytes()))
                .unwrap_or(0);
            Some(virtio_blk::VirtioBlk::with_fast_path(
                cap,
                config.virtio_fast_path,
            ))
        } else {
            None
        };
        let (root_blk_backing, virtio_root_blk) = if let Some(ref root_path) = config.root_blk {
            if !virtio_v2 {
                bail!("read-only block root requires VirtIO v2 devices");
            }
            let backing = ro_block::open_read_only_block(root_path)?;
            let blk = virtio_blk::VirtioBlk::new_read_only(backing.len(), config.virtio_fast_path);
            (Some(backing), Some(blk))
        } else {
            (None, None)
        };
        let virtio_console = virtio_v2.then(virtio_console::VirtioConsole::new);
        let virtio_rng = virtio_v2.then(|| virtio_rng::VirtioRng::new(config.seed));
        let virtio_blk_enabled = virtio_blk.is_some();

        Ok(Machine {
            kvm,
            vm,
            vcpu,
            dev: Devices {
                ram,
                clock: Clock::new(config.quantum),
                schedule: config.schedule.clone(),
                shared: None,
                epoch: config.epoch,
                step: 0,
                stop: None,
                inspect: false,
                idle: false,
                input: None,
                typed: std::collections::VecDeque::new(),
                input_sent: false,
                virtio_console_pending: false,
                timer_armed_at: None,
                io: None,
                switches: None,
                record_buffer: Vec::new(),
                event_pending: false,
                event_buffer: Vec::new(),
                net_config: config.net,
                fb_region: top.fb.map(|(info, _, _)| info),
                cov_region: top.coverage.map(|(info, _)| info),
                disk,
                net_rx_ring: None,
                net_rx_slots: 0,
                tx_queue: std::collections::VecDeque::new(),
                tx_pending: None,
                cluster_mode: false,
                net_rx_pending: false,
                dirty_log_enabled: dirty_log == DirtyLog::On,
                monitor_dirty_pages: std::collections::BTreeSet::new(),
                keyframe_dirty_pages: checkpoint::PageBitmap::default(),
                virtio_blk_enabled,
                clock_is_exits: config.clock == ClockSource::Exits,
                fast_cluster_exits: config.fast_cluster_exits,
                virtio_fast_path: config.virtio_fast_path,
                deferred_irq: false,
                fast_virtio: false,
                shared_timer: false,
                sched_fuzz_ppm: config.sched_fuzz_ppm,
                sched_fuzz_seed: if config.sched_fuzz_ppm == 0 {
                    0
                } else {
                    match config.sched_fuzz_seed {
                        Some(0) => 0x9e37_79b9_7f4a_7c15,
                        Some(s) => s,
                        None => pv::derive_sched_fuzz_seed_from_bytes(
                            &config.seed,
                            config.schedule.seed,
                        ),
                    }
                },
                sched_fuzz: false,
                virtio_irq_pending: false,
                swcount_enabled: config.clock
                    == ClockSource::Branches(CounterEvent::SoftwareConditionalBranches),
                swcount_buf: None,
                swcount_target_written: 0,
                poisoned: None,
            },
            pmem,
            extras,
            config: config.clone(),
            dirty_log,
            manual_dirty_log,
            profile: None,
            pmu: None,
            work: None,
            preempt: preempt::State::default(),
            work_base: 0,
            debugging: None,
            int3s: debug::Int3s::default(),
            deadline: None,
            last_exit: std::time::Instant::now(),
            origin: Origin::Boot,
            checkpoints: checkpoint::Checkpoints::default(),
            branch_stop: None,
            crossing: None,
            exception_trap: None,
            stepped_from: 0,
            skipped: Vec::new(),
            interrupt: interrupt::Shared::new(immediate_exit),
            virtio_fs,
            virtio_vsock,
            virtio_net,
            virtio_gpu,
            virtio_input_ptr,
            virtio_input_kbd,
            virtio_blk,
            virtio_root_blk,
            root_blk_backing,
            virtio_console,
            virtio_rng,
            static_ram_slots,
            dax_slots,
            blank_nested_state,
            shadow,
        })
    }

    /// A machine at step 0: the kernel loaded, the vCPU at its entry point.
    /// A machine that takes neither keyframes nor checkpoints boots with
    /// `DirtyLog::Off`; see [`DirtyLog`].
    pub fn boot(config: &Config, dirty_log: DirtyLog) -> Result<Machine> {
        let mut m = Self::create(config, dirty_log)?;
        let entry = m.write_boot_ram()?;
        m.checkpoints.boot_written = Some(m.dev.ram.clone_written_bitmap());

        cpu::setup_msrs(&m.vcpu)?;
        cpu::setup_sregs(&m.vcpu)?;
        cpu::setup_regs(&m.vcpu, entry)?;
        cpu::setup_fpu(&m.vcpu)?;
        cpu::setup_lapic(&m.vcpu)?;
        Ok(m)
    }

    /// Writes what boot puts in memory (the kernel, initrd, command line, and
    /// page tables) into guest RAM and returns the kernel's entry point.
    fn write_boot_ram(&mut self) -> Result<u64> {
        let kernel = memory::read_file_cached(&self.config.kernel)?;
        self.fixed_kernel(&kernel)?;
        let pmem = self.pmem_regions();
        let spec = Self::boot_spec(&self.config, &kernel, &pmem, self.extras.as_ref());
        let entry = boot::load_into(&mut self.dev.ram, &spec)?;
        boot::write_tables_into(&mut self.dev.ram)?;
        Ok(entry)
    }

    /// Guest physical `(start, len)` pairs for the input image and its store layers.
    fn pmem_regions(&self) -> Vec<(u64, u64)> {
        let lens: Vec<u64> = self.pmem.iter().map(|p| p.len() as u64).collect();
        pmem_starts(self.dev.ram.len() as u64, &lens)
            .into_iter()
            .zip(lens)
            .collect()
    }

    /// What boot loads for a machine of `config` with these memory slots,
    /// `kernel` its kernel's bytes. It takes the machine's fields rather
    /// than the machine, so boot can write into the machine's RAM.
    fn boot_spec<'a>(
        config: &'a Config,
        kernel: &'a [u8],
        pmem: &'a [(u64, u64)],
        extras: Option<&Mapping>,
    ) -> boot::BootSpec<'a> {
        boot::BootSpec {
            kernel,
            initrd: &config.initrd,
            cmdline: &config.cmdline,
            seed: config.seed,
            pmem,
            extras_len: extras.map_or(0, |e| e.len() as u64),
            fb: config.fb,
            coverage: config.coverage,
            net: config.net.is_some(),
            disk: config.disk_mib.is_some() || config.disk_image.is_some() || config.disk_attached,
            root_blk: config.root_blk.is_some(),
            virtio_devices: config.virtio_devices,
            virtio_devices_v2: config.virtio_devices_v2,
        }
    }

    /// Reconstructs a single `PAGE_SIZE` origin page as boot wrote it, without
    /// allocating a full-RAM scratch copy.
    pub(crate) fn read_boot_page(&self, page: u32, out: &mut [u8; PAGE_SIZE]) -> Result<()> {
        let kernel = memory::read_file_cached(&self.config.kernel)?;
        let pmem = self.pmem_regions();
        let spec = Self::boot_spec(&self.config, &kernel, &pmem, self.extras.as_ref());
        let mut target = memory::SinglePageTarget::new(self.dev.ram.len(), page, out);
        boot::load_into(&mut target, &spec)?;
        boot::write_tables_into(&mut target)?;
        Ok(())
    }

    /// Transitions a machine booted with [`DirtyLog::Off`] to [`DirtyLog::On`],
    /// scanning guest RAM so every non-zero or boot-written page is accounted
    /// for by subsequent checkpoints and keyframes. When KVM supports
    /// `KVM_DIRTY_LOG_INITIALLY_SET`, untouched 2 MiB chunks are cleared
    /// immediately while touched 2 MiB boot huge pages stay unsplit and
    /// writable across the first branch.
    pub fn enable_dirty_log(&mut self) -> Result<()> {
        let _ = self.enable_dirty_log_transition()?;
        Ok(())
    }

    /// Like [`Machine::enable_dirty_log`], returning `Ok(true)` when this call
    /// transitioned the machine from `DirtyLog::Off` to `DirtyLog::On` and
    /// `Ok(false)` when dirty logging was already enabled.
    pub(crate) fn enable_dirty_log_transition(&mut self) -> Result<bool> {
        if self.dirty_log == DirtyLog::On {
            return Ok(false);
        }
        self.check_not_poisoned()?;
        self.complete_pending_exit()?;

        let cov_counter_range = self.dev.cov_counter_page_range();
        let touched = self.dev.ram.scan_written_or_nonzero_pages(cov_counter_range);

        let ram_host_addr = self.dev.ram.host_addr();
        let mut updated_static: Vec<(u32, u64, u64)> = Vec::with_capacity(self.static_ram_slots.len());
        let mut updated_dax: Vec<KvmDaxSlot> = Vec::with_capacity(self.dax_slots.len());

        let rollback_slots = |vm: &VmFd,
                              static_done: &[(u32, u64, u64)],
                              dax_done: &[KvmDaxSlot],
                              cov_addr: Option<u64>,
                              shadow: Option<&shadow::ShadowPages>,
                              force_poison: bool|
         -> Result<()> {
            let mut first_rb_err: Option<anyhow::Error> = None;
            for &(slot, start, len) in static_done {
                // SAFETY: `self.dev.ram` outlives `vm`, and `(slot, start, len)`
                // matches a live memslot registered at `Machine::create`.
                if let Err(err) = unsafe {
                    vm.set_user_memory_region(kvm_userspace_memory_region {
                        slot,
                        flags: 0,
                        guest_phys_addr: start,
                        memory_size: len,
                        userspace_addr: ram_host_addr + start,
                    })
                } && first_rb_err.is_none()
                {
                    first_rb_err =
                        Some(anyhow::Error::from(err).context("reverting KVM RAM slot dirty log"));
                }
            }
            if let Some(ca) = cov_addr {
                for ds in dax_done {
                    // SAFETY: `self.dev.ram` outlives `vm`, and `ds` matches a
                    // live DAX memslot registered by `apply_kvm_dax_mappings`.
                    if let Err(err) = unsafe {
                        vm.set_user_memory_region(kvm_userspace_memory_region {
                            slot: ds.slot,
                            flags: 0,
                            guest_phys_addr: ds.gpa,
                            memory_size: ds.len,
                            userspace_addr: ram_host_addr + ca + ds.foffset,
                        })
                    } && first_rb_err.is_none()
                    {
                        first_rb_err = Some(
                            anyhow::Error::from(err).context("reverting KVM DAX slot dirty log"),
                        );
                    }
                }
            }
            if !force_poison
                && (!static_done.is_empty() || !dax_done.is_empty())
                && let Some(sh) = shadow
                && let Err(err) = sh.slots_changed()
                && first_rb_err.is_none()
            {
                first_rb_err = Some(err);
            }
            match first_rb_err {
                None => Ok(()),
                Some(err) => Err(err),
            }
        };

        for &(slot, start, len) in &self.static_ram_slots {
            // SAFETY: `self.dev.ram` outlives `self.vm`, and `(slot, start, len)`
            // matches the live memslot registered at `Machine::create`.
            if let Err(err) = unsafe {
                self.vm.set_user_memory_region(kvm_userspace_memory_region {
                    slot,
                    flags: KVM_MEM_LOG_DIRTY_PAGES,
                    guest_phys_addr: start,
                    memory_size: len,
                    userspace_addr: ram_host_addr + start,
                })
            } {
                let cause = anyhow::Error::from(err).context("enabling KVM dirty logging on RAM slot");
                if let Err(rb_err) = rollback_slots(
                    &self.vm,
                    &updated_static,
                    &updated_dax,
                    None,
                    self.shadow.as_ref(),
                    false,
                ) {
                    let msg = format!("KVM dirty-log promotion rollback failed: {rb_err:#}");
                    self.dev.poisoned = Some(msg.clone());
                    return Err(cause.context(msg));
                }
                return Err(cause);
            }
            updated_static.push((slot, start, len));
        }

        let cov_addr = self.dev.cov_region.map(|c| c.addr);
        if let Some(ca) = cov_addr {
            for &ds in &self.dax_slots {
                if !ds.dirty_log {
                    continue;
                }
                // SAFETY: `self.dev.ram` outlives `self.vm`, and `ds` matches the
                // live DAX memslot.
                if let Err(err) = unsafe {
                    self.vm.set_user_memory_region(kvm_userspace_memory_region {
                        slot: ds.slot,
                        flags: KVM_MEM_LOG_DIRTY_PAGES,
                        guest_phys_addr: ds.gpa,
                        memory_size: ds.len,
                        userspace_addr: ram_host_addr + ca + ds.foffset,
                    })
                } {
                    let cause = anyhow::Error::from(err).context("enabling KVM dirty logging on DAX slot");
                    if let Err(rb_err) = rollback_slots(
                        &self.vm,
                        &updated_static,
                        &updated_dax,
                        Some(ca),
                        self.shadow.as_ref(),
                        false,
                    ) {
                        let msg = format!("KVM dirty-log promotion rollback failed: {rb_err:#}");
                        self.dev.poisoned = Some(msg.clone());
                        return Err(cause.context(msg));
                    }
                    return Err(cause);
                }
                updated_dax.push(ds);
            }
        }

        if self.manual_dirty_log.initially_set {
            let ram_pages = self.dev.ram.len() / PAGE_SIZE;
            let mut touched_mask = vec![false; ram_pages];
            for &p in &touched {
                if p < ram_pages {
                    touched_mask[p] = true;
                }
            }
            for &(slot, start, len) in &self.static_ram_slots {
                if let Err(err) = kvm_dirty::clear_slot_untouched_huge_chunks(
                    &self.vm,
                    slot,
                    start,
                    len as usize,
                    RAM_BASE,
                    PAGE_SIZE,
                    &touched_mask,
                ) {
                    if let Err(rb_err) = rollback_slots(
                        &self.vm,
                        &updated_static,
                        &updated_dax,
                        cov_addr,
                        self.shadow.as_ref(),
                        false,
                    ) {
                        let msg = format!("KVM dirty-log promotion rollback failed: {rb_err:#}");
                        self.dev.poisoned = Some(msg.clone());
                        return Err(err.context(msg));
                    }
                    return Err(err);
                }
            }
        }

        if let Some(shadow) = &self.shadow
            && let Err(err) = shadow.dirty_log_read(&self.vm, &self.dev.ram)
        {
            let rb = rollback_slots(
                &self.vm,
                &updated_static,
                &updated_dax,
                cov_addr,
                self.shadow.as_ref(),
                true,
            );
            let msg = match rb {
                Ok(()) => format!(
                    "Hyper-V shadow synchronization failed ({}): {err:#}",
                    checkpoint::DIRTY_LOG_ROLLBACK_FAILED_MARKER
                ),
                Err(rb_err) => format!(
                    "Hyper-V shadow synchronization and {}: {rb_err:#}",
                    checkpoint::DIRTY_LOG_ROLLBACK_FAILED_MARKER
                ),
            };
            self.dev.poisoned = Some(msg.clone());
            return Err(err.context(msg));
        }

        // Clear `VM_HUGEPAGE` (`MADV_NOHUGEPAGE`) so newly faulted pages under
        // 4 KiB dirty logging allocate directly as 4 KiB without synchronous
        // THP compaction, while already-allocated boot huge pages stay intact.
        self.dev.ram.advise_no_huge_pages();

        for p in touched {
            self.checkpoints.since.insert(p as u32);
            self.dev.keyframe_dirty_pages.insert(p);
        }
        self.checkpoints.dirty_log_synced = false;
        self.dirty_log = DirtyLog::On;
        self.dev.dirty_log_enabled = true;
        Ok(true)
    }

    /// Reverts a freshly promoted [`DirtyLog::On`] machine (with no live
    /// checkpoints) back to [`DirtyLog::Off`] if a sibling node fails cluster
    /// dirty-log promotion.
    pub(crate) fn disable_dirty_log(&mut self) -> Result<()> {
        if self.dirty_log == DirtyLog::Off {
            return Ok(());
        }
        if self.has_checkpoints() {
            bail!("cannot disable dirty logging while checkpoints are live");
        }
        let ram_host_addr = self.dev.ram.host_addr();
        let mut first_err: Option<anyhow::Error> = None;
        for &(slot, start, len) in &self.static_ram_slots {
            // SAFETY: `self.dev.ram` outlives `self.vm`, and `(slot, start, len)`
            // matches a live memslot registered at `Machine::create`.
            if let Err(err) = unsafe {
                self.vm.set_user_memory_region(kvm_userspace_memory_region {
                    slot,
                    flags: 0,
                    guest_phys_addr: start,
                    memory_size: len,
                    userspace_addr: ram_host_addr + start,
                })
            } && first_err.is_none()
            {
                first_err =
                    Some(anyhow::Error::from(err).context("disabling KVM RAM slot dirty log"));
            }
        }
        if let Some(cov) = self.dev.cov_region {
            for ds in &self.dax_slots {
                if !ds.dirty_log {
                    continue;
                }
                // SAFETY: `self.dev.ram` outlives `self.vm`, and `ds` matches a
                // live DAX memslot registered by `apply_kvm_dax_mappings`.
                if let Err(err) = unsafe {
                    self.vm.set_user_memory_region(kvm_userspace_memory_region {
                        slot: ds.slot,
                        flags: 0,
                        guest_phys_addr: ds.gpa,
                        memory_size: ds.len,
                        userspace_addr: ram_host_addr + cov.addr + ds.foffset,
                    })
                } && first_err.is_none()
                {
                    first_err =
                        Some(anyhow::Error::from(err).context("disabling KVM DAX slot dirty log"));
                }
            }
        }
        if let Some(err) = first_err {
            let msg = format!("KVM dirty-log disable rollback failed: {err:#}");
            self.dev.poisoned = Some(msg.clone());
            return Err(err.context(msg));
        }
        if let Some(shadow) = &self.shadow
            && let Err(err) = shadow.slots_changed()
        {
            let msg = format!("Hyper-V shadow sync failed during dirty-log disable: {err:#}");
            self.dev.poisoned = Some(msg.clone());
            return Err(err.context(msg));
        }
        let _ = self.dev.ram.prefer_huge_pages();
        self.checkpoints.since.clear();
        self.dev.keyframe_dirty_pages.clear();
        self.dev.monitor_dirty_pages.clear();
        self.dirty_log = DirtyLog::Off;
        self.dev.dirty_log_enabled = false;
        Ok(())
    }

    /// Whether this machine supports reading dirty pages without immediately
    /// write-protecting them (`KVM_CAP_MANUAL_DIRTY_LOG_PROTECT2`).
    pub(crate) fn supports_manual_dirty_log(&self) -> bool {
        self.manual_dirty_log.enabled
    }

    /// Retains already-cleared dirty pages in retryable machine state if a
    /// multi-slot dirty-log drain or Hyper-V shadow flush fails mid-way so a
    /// subsequent retry never loses cleared pages.
    fn retain_drained_dirty_pages(&mut self, pages: &[usize]) {
        if pages.is_empty() {
            return;
        }
        let mut retained = pages.to_vec();
        self.dev.exclude_cov_counter_pages(&mut retained);
        for p in retained {
            self.checkpoints.pending.insert(p);
            self.checkpoints.since.insert(p as u32);
            self.dev.keyframe_dirty_pages.insert(p);
            self.dev.ram.mark_page(p);
        }
    }

    fn read_kvm_dirty_log(&mut self, clear_after_read: bool) -> Result<Vec<usize>> {
        let manual = self.manual_dirty_log.enabled;
        let do_clear = clear_after_read && manual;
        let mut staged: Vec<(u32, usize, Vec<u64>, Vec<usize>)> = if do_clear {
            Vec::with_capacity(self.static_ram_slots.len() + self.dax_slots.len())
        } else {
            Vec::new()
        };
        let mut pages: Vec<usize> = Vec::new();
        let mut non_manual_read_any = false;

        // Phase 1: read every slot's dirty bitmap before clearing any slot in
        // manual-protect mode. When manual-protect is off, `get_dirty_log`
        // itself consumes each slot, so retain earlier slots' pages on error.
        let mut phase1_err: Option<anyhow::Error> = None;
        for &(slot, start, len) in &self.static_ram_slots {
            match self
                .vm
                .get_dirty_log(slot, len as usize)
                .context("reading the dirty log")
            {
                Ok(dirty) => {
                    let first = (start / PAGE_SIZE as u64) as usize;
                    let num_pages = len as usize / PAGE_SIZE;
                    if do_clear {
                        let mut slot_pages = Vec::new();
                        kvm_dirty::collect_dirty_pages_4k(&dirty, num_pages, first, &mut slot_pages);
                        staged.push((slot, len as usize, dirty, slot_pages));
                    } else {
                        kvm_dirty::collect_dirty_pages_4k(&dirty, num_pages, first, &mut pages);
                        if !manual {
                            non_manual_read_any = true;
                        }
                    }
                }
                Err(err) => {
                    phase1_err = Some(err);
                    break;
                }
            }
        }
        if phase1_err.is_none()
            && !self.dax_slots.is_empty()
            && let Some(cov) = self.dev.cov_region
        {
            for ds in &self.dax_slots {
                if !ds.dirty_log {
                    continue;
                }
                match self
                    .vm
                    .get_dirty_log(ds.slot, ds.len as usize)
                    .context("reading the virtio-fs DAX dirty log")
                {
                    Ok(dirty) => {
                        let first = ((cov.addr + ds.foffset) / PAGE_SIZE as u64) as usize;
                        let num_pages = ds.len as usize / PAGE_SIZE;
                        if do_clear {
                            let mut slot_pages = Vec::new();
                            kvm_dirty::collect_dirty_pages_4k(
                                &dirty,
                                num_pages,
                                first,
                                &mut slot_pages,
                            );
                            staged.push((ds.slot, ds.len as usize, dirty, slot_pages));
                        } else {
                            kvm_dirty::collect_dirty_pages_4k(&dirty, num_pages, first, &mut pages);
                            if !manual {
                                non_manual_read_any = true;
                            }
                        }
                    }
                    Err(err) => {
                        phase1_err = Some(err);
                        break;
                    }
                }
            }
        }
        if let Some(err) = phase1_err {
            if !manual && non_manual_read_any {
                self.retain_drained_dirty_pages(&pages);
                if let Some(shadow) = &self.shadow
                    && let Err(shadow_err) = shadow.dirty_log_read(&self.vm, &self.dev.ram)
                {
                    let msg = format!(
                        "Hyper-V shadow synchronization failed after partial dirty-log read: {shadow_err:#}"
                    );
                    self.dev.poisoned = Some(msg.clone());
                    return Err(err.context(msg));
                }
            }
            return Err(err);
        }

        // Phase 2: clear slots (manual-protect drain only), retaining every
        // already-cleared slot's pages if a later slot clear fails.
        let mut cleared_any = false;
        let mut cleared_pages: Vec<usize> = Vec::new();
        let mut clear_err: Option<anyhow::Error> = None;
        if do_clear {
            for (slot, len, dirty, slot_pages) in &staged {
                match kvm_dirty::clear_slot_dirty_bitmap(&self.vm, *slot, *len, PAGE_SIZE, dirty) {
                    Ok(did_clear) => {
                        cleared_any |= did_clear;
                        cleared_pages.extend(slot_pages);
                    }
                    Err(err) => {
                        clear_err = Some(err);
                        break;
                    }
                }
            }
        }

        // Without manual protect, KVM_GET_DIRTY_LOG itself write-protects.
        // With manual protect, write-protection happens only when we cleared bits.
        if (!manual || cleared_any)
            && let Some(shadow) = &self.shadow
            && let Err(shadow_err) = shadow.dirty_log_read(&self.vm, &self.dev.ram)
        {
            if !manual {
                self.retain_drained_dirty_pages(&pages);
            } else {
                self.retain_drained_dirty_pages(&cleared_pages);
            }
            let msg = format!(
                "Hyper-V shadow synchronization failed after dirty-log clear: {shadow_err:#}"
            );
            self.dev.poisoned = Some(msg.clone());
            return Err(match clear_err {
                Some(err) => err.context(msg),
                None => shadow_err.context(msg),
            });
        }

        if let Some(err) = clear_err {
            self.retain_drained_dirty_pages(&cleared_pages);
            return Err(err);
        }

        if do_clear {
            let total: usize = staged.iter().map(|(_, _, _, p)| p.len()).sum();
            pages.reserve(total);
            for (_, _, _, slot_pages) in staged {
                pages.extend(slot_pages);
            }
        }
        Ok(pages)
    }

    /// Reads and clears KVM's dirty log for guest RAM and any active
    /// `virtio-fs` DAX memslots, translating aliased DAX pages back to their
    /// canonical backing RAM page indices.
    pub(crate) fn drain_dirty_log(&mut self) -> Result<Vec<usize>> {
        self.read_kvm_dirty_log(true)
    }

    /// Reads KVM's dirty log WITHOUT clearing or write-protecting dirty pages
    /// when `KVM_CAP_MANUAL_DIRTY_LOG_PROTECT2` is active (falling back to
    /// [`Machine::drain_dirty_log`] otherwise).
    pub(crate) fn peek_dirty_log(&mut self) -> Result<Vec<usize>> {
        self.read_kvm_dirty_log(false)
    }

    /// Selectively clears and write-protects cold `pages` in KVM's dirty log
    /// when `KVM_CAP_MANUAL_DIRTY_LOG_PROTECT2` is active, leaving hot working-set
    /// pages writable so subsequent branches avoid NPT write-protection faults.
    pub(crate) fn clear_dirty_pages(&mut self, pages: &[usize]) -> Result<()> {
        if !self.manual_dirty_log.enabled || pages.is_empty() {
            return Ok(());
        }
        let mut cleared_any = false;
        let mut first_err: Option<anyhow::Error> = None;
        for &(slot, start, len) in &self.static_ram_slots {
            let slot_first_page = (start / PAGE_SIZE as u64) as usize;
            let slot_pages = len as usize / PAGE_SIZE;
            let slot_end_page = slot_first_page + slot_pages;
            let mut bitmap = Vec::new();
            for &p in pages {
                if p >= slot_first_page && p < slot_end_page {
                    if bitmap.is_empty() {
                        bitmap.resize(slot_pages.div_ceil(64), 0u64);
                    }
                    let rel = p - slot_first_page;
                    bitmap[rel / 64] |= 1u64 << (rel % 64);
                }
            }
            if !bitmap.is_empty() {
                match kvm_dirty::clear_slot_dirty_bitmap(
                    &self.vm,
                    slot,
                    len as usize,
                    PAGE_SIZE,
                    &bitmap,
                ) {
                    Ok(did_clear) => cleared_any |= did_clear,
                    Err(err) => {
                        first_err = Some(err);
                        break;
                    }
                }
            }
        }
        if cleared_any
            && let Some(shadow) = &self.shadow
            && let Err(shadow_err) = shadow.dirty_log_read(&self.vm, &self.dev.ram)
        {
            let msg = format!(
                "Hyper-V shadow synchronization failed after clearing cold dirty pages: {shadow_err:#}"
            );
            self.dev.poisoned = Some(msg.clone());
            return Err(match first_err {
                Some(err) => err.context(msg),
                None => shadow_err.context(msg),
            });
        }
        match first_err {
            Some(err) => Err(err),
            None => Ok(()),
        }
    }

    /// The number of exits so far.
    pub fn step(&self) -> u64 {
        self.dev.step
    }

    /// The step of the exit that last armed the timer since this machine
    /// was booted or restored, which only the monitor sees.
    pub fn timer_armed_at(&self) -> Option<u64> {
        self.dev.timer_armed_at
    }

    /// Guest branches counted so far, when virtual time follows them.
    pub fn branches(&self) -> u64 {
        self.work.as_ref().map_or(self.work_base, |w| w.total)
    }

    /// Lets go of the counters the thread that ran the machine opened,
    /// which count that thread's guest alone, so the machine can run on
    /// another thread, where its next run opens counters of its own with
    /// the branches counted so far as their base. Between runs only, at
    /// a step's start, where the count is settled.
    pub fn release_counters(&mut self) {
        self.work_base = self.branches();
        self.work = None;
    }

    /// Virtual nanoseconds since boot.
    pub fn now(&self) -> u64 {
        self.dev.clock.now
    }

    pub fn config(&self) -> &Config {
        &self.config
    }

    /// The number of pages in the VM's allocated RAM.
    pub fn ram_pages(&self) -> usize {
        self.dev.ram.len() / PAGE_SIZE
    }

    /// Stops the machine at `deadline` with [`Stop::TimedOut`], wherever
    /// the guest is then, even computing without exits. The thread that
    /// calls [`Machine::run`] is the one stopped.
    pub fn set_deadline(&mut self, deadline: Option<std::time::Instant>) {
        self.deadline = deadline.map(Deadline::At);
    }

    /// Stops the machine with [`Stop::TimedOut`] `limit` after `from`, as
    /// [`Machine::set_deadline`] does, once another thread sets the limit.
    /// Until then the machine runs with no deadline.
    pub fn set_late_deadline(&mut self, from: std::time::Instant, limit: LateLimit) {
        self.deadline = Some(Deadline::Late { from, limit });
    }

    /// Writes the switches still pending as a batch at the machine's
    /// step, as a machine that stops there writes them. For a replay
    /// paused at the step where the host's time limit stopped its
    /// recording: the replay's guest has not stopped, and the recording's
    /// trace ends with that batch. Nothing when no switch is pending.
    pub fn finish_switches(&mut self, obs: &mut dyn Observer) {
        self.dev.finish_switches(obs);
    }

    /// Where the vCPU is now, and how long since the guest last exited.
    fn stall(&self) -> Result<Stall> {
        let rip = self.vcpu.get_regs()?.rip;
        let mode = if self.vcpu.get_sregs()?.cs.dpl == USER_DPL {
            CpuMode::User
        } else {
            CpuMode::Kernel
        };
        Ok(Stall {
            rip,
            mode,
            since_exit: self.last_exit.elapsed(),
        })
    }

    /// Runs until the guest stops, or until step `until` if given.
    ///
    /// The machine's counters count only in here. A counter counts its
    /// thread's guest, whichever machine's that is, and a thread can run
    /// another machine between two calls, as `falsim gdb` runs the forks
    /// it inspects the process with before the fork it debugs goes on.
    pub fn run(&mut self, until: Option<u64>, obs: &mut dyn Observer) -> Result<Outcome> {
        self.check_not_poisoned()?;
        if self.config.preemption == Preemption::FixedV1
            && !self.single_stepping()
            && self.dev.stop.is_none()
            && until.is_none_or(|n| n > self.step())
        {
            return self.run_live(Bounds::step(until), obs);
        }
        self.run_once(until, obs)
    }

    /// Run one attempt when the caller owns a restart point and handles
    /// [`Skid`]. Live machines should use [`Machine::run`].
    pub fn run_once(&mut self, until: Option<u64>, obs: &mut dyn Observer) -> Result<Outcome> {
        self.check_not_poisoned()?;
        self.run_attempt(Bounds::step(until), obs)
    }

    /// Enables or disables cluster mode on this machine. In cluster mode,
    /// `PORT_IDLE` yields [`Outcome::Idle`] instead of stalling, and
    /// `PORT_NET_TX` buffers timestamped Ethernet frames for the cluster
    /// coordinator.
    pub fn set_cluster_mode(&mut self, enabled: bool) {
        self.dev.cluster_mode = enabled;
    }

    pub fn set_disk(&mut self, disk: std::sync::Arc<std::sync::Mutex<disk::VirtualDisk>>) {
        let cap = disk.lock().ok().map(|g| g.capacity_bytes()).unwrap_or(0);
        if let Some(blk) = self.virtio_blk.as_mut() {
            blk.set_capacity_bytes(cap);
        }
        self.dev.disk = Some(disk);
    }

    pub fn clear_disk(&mut self) {
        self.dev.disk = None;
        self.virtio_blk = None;
        self.dev.virtio_blk_enabled = false;
    }

    pub fn disk(&self) -> Option<std::sync::Arc<std::sync::Mutex<disk::VirtualDisk>>> {
        self.dev.disk.clone()
    }

    pub fn disk_stats(&self) -> Option<disk::DiskStats> {
        self.dev
            .disk
            .as_ref()
            .and_then(|d| d.lock().ok().map(|g| g.stats()))
    }

    /// Clones the in-memory I/O and context-switch trace encoders so an
    /// in-progress interactive snapshot can restore pending/staged switch
    /// batches that have not yet been flushed to the trace.
    pub fn encoders(
        &self,
    ) -> (
        Option<falsim_trace::io_records::Encoder>,
        Option<falsim_trace::switches::Encoder>,
    ) {
        (self.dev.io.clone(), self.dev.switches.clone())
    }

    /// Replaces the in-memory I/O and context-switch trace encoders after a
    /// live snapshot restore.
    pub fn set_encoders(
        &mut self,
        io: Option<falsim_trace::io_records::Encoder>,
        switches: Option<falsim_trace::switches::Encoder>,
    ) {
        self.dev.io = io;
        self.dev.switches = switches;
    }

    /// Runs a cluster time-slice: executes until `self.now() >= horizon_ns`,
    /// `max_steps` steps have elapsed, the guest goes idle ([`Outcome::Idle`]),
    /// is interrupted, or stops.
    ///
    /// Outbound Ethernet frames written via `PORT_NET_TX` are stamped with the
    /// post-step virtual clock and buffered in `tx_queue` so a node can execute
    /// across its entire causally-safe lookahead window without breaking early.
    /// When `allow_idle_skip` is true and the guest goes idle with a local timer
    /// strictly before `horizon_ns`, the slice advances directly to that timer
    /// and continues running inside the same window.
    pub fn run_cluster_slice(
        &mut self,
        horizon_ns: u64,
        max_steps: u64,
        allow_idle_skip: bool,
        obs: &mut dyn Observer,
    ) -> Result<Outcome> {
        self.check_not_poisoned()?;
        let until_step = self.dev.step.saturating_add(max_steps);
        let bounds = Bounds {
            now: Some(horizon_ns),
            allow_idle_skip,
            ..Bounds::step(Some(until_step))
        };
        if self.config.preemption == Preemption::FixedV1 && self.dev.stop.is_none() {
            return self.run_live(bounds, obs);
        }
        self.run_attempt(bounds, obs)
    }

    /// Takes all outbound Ethernet frames transmitted by the guest since the
    /// last call, each paired with its guest virtual clock timestamp (`now`).
    pub fn take_tx_frames(&mut self) -> Vec<(u64, Vec<u8>)> {
        let mut out: Vec<(u64, Vec<u8>)> = self.dev.tx_queue.drain(..).collect();
        if let Some(vnet) = self.virtio_net.as_mut() {
            out.extend(vnet.take_tx_frames());
        }
        out
    }

    pub fn take_vsock_requests(&mut self) -> Vec<(u64, u64, Vec<u8>)> {
        self.virtio_vsock
            .as_mut()
            .map_or_else(Vec::new, virtio_vsock::VirtioVsock::take_http_requests)
    }

    pub fn take_vsock_closed_conns(&mut self) -> Vec<u64> {
        self.virtio_vsock
            .as_mut()
            .map_or_else(Vec::new, virtio_vsock::VirtioVsock::take_closed_conns)
    }

    /// Delivers a VirtIO device interrupt: when `TRACE_FLAG_FAST_VIRTIO` is
    /// active, writes `status` into `falsim_shared.virtio_isr[slot]` and
    /// raises `PENDING_VIRTIO_FAST` (zero MMIO status/ack and zero 8259 PIC
    /// exits); otherwise updates the legacy PIC IRQ line.
    fn deliver_virtio_irq(
        &mut self,
        slot: u32,
        legacy_irq: u32,
        status: u32,
        level: bool,
        wake_idle: bool,
    ) -> Result<()> {
        if self.dev.fast_virtio {
            if status != 0 && self.dev.publish_fast_virtio_isr(slot, status)? {
                if !self.inject(pv::PENDING_VIRTIO_FAST)? {
                    self.dev.virtio_irq_pending = true;
                }
                if wake_idle {
                    self.dev.idle = false;
                }
            }
            return Ok(());
        }
        self.vm
            .set_irq_line(legacy_irq, level)
            .with_context(|| format!("setting virtio slot {slot} IRQ line {legacy_irq}"))?;
        if wake_idle && level {
            self.dev.idle = false;
        }
        Ok(())
    }

    /// Maps a VirtIO-MMIO guest physical address to `(slot, register_offset)`
    /// when that device is attached to this machine.
    fn virtio_mmio_slot(&self, addr: u64) -> Option<(u32, u16)> {
        if (VIRTIO_FS_MMIO_BASE..VIRTIO_FS_MMIO_BASE + VIRTIO_FS_MMIO_SIZE).contains(&addr)
            && self.virtio_fs.is_some()
        {
            Some((pv::VIRTIO_SLOT_FS, (addr - VIRTIO_FS_MMIO_BASE) as u16))
        } else if (VIRTIO_VSOCK_MMIO_BASE..VIRTIO_VSOCK_MMIO_BASE + VIRTIO_VSOCK_MMIO_SIZE)
            .contains(&addr)
            && self.virtio_vsock.is_some()
        {
            Some((pv::VIRTIO_SLOT_VSOCK, (addr - VIRTIO_VSOCK_MMIO_BASE) as u16))
        } else if (VIRTIO_NET_MMIO_BASE..VIRTIO_NET_MMIO_BASE + VIRTIO_NET_MMIO_SIZE)
            .contains(&addr)
            && self.virtio_net.is_some()
        {
            Some((pv::VIRTIO_SLOT_NET, (addr - VIRTIO_NET_MMIO_BASE) as u16))
        } else if (VIRTIO_GPU_MMIO_BASE..VIRTIO_GPU_MMIO_BASE + VIRTIO_GPU_MMIO_SIZE)
            .contains(&addr)
            && self.virtio_gpu.is_some()
        {
            Some((pv::VIRTIO_SLOT_GPU, (addr - VIRTIO_GPU_MMIO_BASE) as u16))
        } else if (VIRTIO_INPUT_PTR_MMIO_BASE
            ..VIRTIO_INPUT_PTR_MMIO_BASE + VIRTIO_INPUT_PTR_MMIO_SIZE)
            .contains(&addr)
            && self.virtio_input_ptr.is_some()
        {
            Some((
                pv::VIRTIO_SLOT_INPUT_PTR,
                (addr - VIRTIO_INPUT_PTR_MMIO_BASE) as u16,
            ))
        } else if (VIRTIO_INPUT_KBD_MMIO_BASE
            ..VIRTIO_INPUT_KBD_MMIO_BASE + VIRTIO_INPUT_KBD_MMIO_SIZE)
            .contains(&addr)
            && self.virtio_input_kbd.is_some()
        {
            Some((
                pv::VIRTIO_SLOT_INPUT_KBD,
                (addr - VIRTIO_INPUT_KBD_MMIO_BASE) as u16,
            ))
        } else if (VIRTIO_BLK_MMIO_BASE..VIRTIO_BLK_MMIO_BASE + VIRTIO_BLK_MMIO_SIZE)
            .contains(&addr)
            && self.virtio_blk.is_some()
        {
            Some((pv::VIRTIO_SLOT_BLK, (addr - VIRTIO_BLK_MMIO_BASE) as u16))
        } else if (VIRTIO_CONSOLE_MMIO_BASE..VIRTIO_CONSOLE_MMIO_BASE + VIRTIO_CONSOLE_MMIO_SIZE)
            .contains(&addr)
            && self.virtio_console.is_some()
        {
            Some((
                pv::VIRTIO_SLOT_CONSOLE,
                (addr - VIRTIO_CONSOLE_MMIO_BASE) as u16,
            ))
        } else if (VIRTIO_RNG_MMIO_BASE..VIRTIO_RNG_MMIO_BASE + VIRTIO_RNG_MMIO_SIZE)
            .contains(&addr)
            && self.virtio_rng.is_some()
        {
            Some((pv::VIRTIO_SLOT_RNG, (addr - VIRTIO_RNG_MMIO_BASE) as u16))
        } else if (VIRTIO_ROOT_BLK_MMIO_BASE
            ..VIRTIO_ROOT_BLK_MMIO_BASE + VIRTIO_ROOT_BLK_MMIO_SIZE)
            .contains(&addr)
            && self.virtio_root_blk.is_some()
            && self.root_blk_backing.is_some()
        {
            Some((
                pv::VIRTIO_SLOT_ROOT_BLK,
                (addr - VIRTIO_ROOT_BLK_MMIO_BASE) as u16,
            ))
        } else {
            None
        }
    }

    /// Dispatches a VirtIO register write (from either MMIO or fast-path
    /// `PORT_VIRTIO_NOTIFY`). Returns `Some(PORT_BLK_REQ)` only when a block
    /// I/O latency fault advanced virtual time.
    fn write_virtio_slot(
        &mut self,
        slot: u32,
        offset: u16,
        val: u64,
        sync: bool,
        obs: &mut dyn Observer,
    ) -> Result<Option<u16>> {
        match slot {
            pv::VIRTIO_SLOT_FS if self.virtio_fs.is_some() => {
                let cov_region = self.dev.cov_region;
                let ram_host_addr = self.dev.ram.host_addr();
                let ram_len = self.dev.ram.len();
                let dirty_log = self.dirty_log;
                let initially_set = self.manual_dirty_log.initially_set;
                let vm = &self.vm;
                let dax_slots = &mut self.dax_slots;
                let monitor_dirty_pages = &mut self.dev.monitor_dirty_pages;
                let checkpoints_since = &mut self.checkpoints.since;
                let Some(vfs) = self.virtio_fs.as_mut() else {
                    unreachable!()
                };
                let outcome = vfs.write_at(
                    offset,
                    val,
                    0,
                    &mut self.dev.ram,
                    virtio_fs::FsAccess::new(PAGE_SIZE as u64, self.dev.epoch, self.dev.clock.now),
                    |prev_mappings, staged_mappings| {
                        let Some(cov) = cov_region else {
                            bail!("virtio-fs DAX remap requested without coverage region");
                        };
                        apply_kvm_dax_mappings(
                            vm,
                            dax_slots,
                            dirty_log,
                            initially_set,
                            monitor_dirty_pages,
                            checkpoints_since,
                            cov,
                            ram_host_addr,
                            ram_len,
                            prev_mappings,
                            staged_mappings,
                        )
                    },
                )?;
                let status = if self.dev.fast_virtio {
                    vfs.take_interrupt_status()
                } else {
                    0
                };
                if let Some(shadow) = &self.shadow {
                    shadow.slots_changed()?;
                }
                if self.dev.dirty_log_enabled {
                    self.dev.monitor_dirty_pages.extend(outcome.dirty_pages);
                }
                if self.dev.fast_virtio {
                    self.deliver_virtio_irq(pv::VIRTIO_SLOT_FS, VIRTIO_FS_IRQ, status, false, false)?;
                } else if let Some(level) = outcome.irq_level {
                    self.deliver_virtio_irq(pv::VIRTIO_SLOT_FS, VIRTIO_FS_IRQ, 0, level, false)?;
                }
                Ok(None)
            }
            pv::VIRTIO_SLOT_VSOCK => {
                if let Some(vsock) = self.virtio_vsock.as_mut() {
                    let now_ns = self.dev.clock.now;
                    let outcome = vsock.write(offset, val, now_ns, 0, &mut self.dev.ram)?;
                    let status = if self.dev.fast_virtio {
                        vsock.take_interrupt_status()
                    } else {
                        0
                    };
                    if self.dev.dirty_log_enabled {
                        self.dev.monitor_dirty_pages.extend(outcome.dirty_pages);
                    }
                    self.deliver_virtio_irq(
                        pv::VIRTIO_SLOT_VSOCK,
                        VIRTIO_VSOCK_IRQ,
                        status,
                        outcome.irq_level,
                        false,
                    )?;
                }
                Ok(None)
            }
            pv::VIRTIO_SLOT_NET => {
                if let Some(net) = self.virtio_net.as_mut() {
                    let now_ns = self.dev.clock.now;
                    let outcome = net.write(offset, val, now_ns, 0, &mut self.dev.ram)?;
                    let status = if self.dev.fast_virtio {
                        net.take_interrupt_status()
                    } else {
                        0
                    };
                    if self.dev.dirty_log_enabled {
                        self.dev.monitor_dirty_pages.extend(outcome.dirty_pages);
                    }
                    self.deliver_virtio_irq(
                        pv::VIRTIO_SLOT_NET,
                        VIRTIO_NET_IRQ,
                        status,
                        outcome.irq_level,
                        false,
                    )?;
                }
                Ok(None)
            }
            pv::VIRTIO_SLOT_GPU => {
                if let Some(gpu) = self.virtio_gpu.as_mut() {
                    let outcome = gpu.write(offset, val, 0, &mut self.dev.ram)?;
                    let status = if self.dev.fast_virtio {
                        gpu.take_interrupt_status()
                    } else {
                        0
                    };
                    if self.dev.dirty_log_enabled {
                        self.dev.monitor_dirty_pages.extend(outcome.dirty_pages);
                    }
                    self.deliver_virtio_irq(
                        pv::VIRTIO_SLOT_GPU,
                        VIRTIO_GPU_IRQ,
                        status,
                        outcome.irq_level,
                        false,
                    )?;
                }
                Ok(None)
            }
            pv::VIRTIO_SLOT_INPUT_PTR => {
                if let Some(ptr) = self.virtio_input_ptr.as_mut() {
                    let outcome = ptr.write(offset, val, 0, &mut self.dev.ram)?;
                    let status = if self.dev.fast_virtio {
                        ptr.take_interrupt_status()
                    } else {
                        0
                    };
                    if self.dev.dirty_log_enabled {
                        self.dev.monitor_dirty_pages.extend(outcome.dirty_pages);
                    }
                    self.deliver_virtio_irq(
                        pv::VIRTIO_SLOT_INPUT_PTR,
                        VIRTIO_INPUT_PTR_IRQ,
                        status,
                        outcome.irq_level,
                        false,
                    )?;
                }
                Ok(None)
            }
            pv::VIRTIO_SLOT_INPUT_KBD => {
                if let Some(kbd) = self.virtio_input_kbd.as_mut() {
                    let outcome = kbd.write(offset, val, 0, &mut self.dev.ram)?;
                    let status = if self.dev.fast_virtio {
                        kbd.take_interrupt_status()
                    } else {
                        0
                    };
                    if self.dev.dirty_log_enabled {
                        self.dev.monitor_dirty_pages.extend(outcome.dirty_pages);
                    }
                    self.deliver_virtio_irq(
                        pv::VIRTIO_SLOT_INPUT_KBD,
                        VIRTIO_INPUT_KBD_IRQ,
                        status,
                        outcome.irq_level,
                        false,
                    )?;
                }
                Ok(None)
            }
            pv::VIRTIO_SLOT_BLK => {
                if let Some(blk) = self.virtio_blk.as_mut() {
                    let outcome = if offset == virtio_mmio::REG_QUEUE_NOTIFY {
                        blk.notify_queue(
                            val as u32,
                            sync && self.dev.fast_virtio,
                            self.dev.disk.as_ref(),
                            0,
                            &mut self.dev.ram,
                        )?
                    } else {
                        blk.write_mmio(
                            offset,
                            val as u32,
                            self.dev.disk.as_ref(),
                            0,
                            &mut self.dev.ram,
                        )?
                    };
                    let status = if self.dev.fast_virtio {
                        blk.take_interrupt_status()
                    } else {
                        0
                    };
                    if self.dev.dirty_log_enabled {
                        self.dev.monitor_dirty_pages.extend(outcome.dirty_pages);
                    }
                    self.deliver_virtio_irq(
                        pv::VIRTIO_SLOT_BLK,
                        VIRTIO_BLK_IRQ,
                        status,
                        outcome.irq_level,
                        false,
                    )?;
                    if outcome.delay_ns > 0 {
                        self.dev.complete_delayed_block(outcome.delay_ns, obs)?;
                        return Ok(Some(pv::PORT_BLK_REQ));
                    }
                }
                Ok(None)
            }
            pv::VIRTIO_SLOT_CONSOLE => {
                if let Some(con) = self.virtio_console.as_mut() {
                    let outcome = con.write_mmio(offset, val as u32, 0, &mut self.dev.ram)?;
                    for chunk in &outcome.tx_chunks {
                        virtio_console::emit_console_output(
                            self.dev.step,
                            self.dev.clock.now,
                            chunk,
                            obs,
                        );
                    }
                    let status = if self.dev.fast_virtio {
                        con.take_interrupt_status()
                    } else {
                        0
                    };
                    let con_pending = con.irq_pending();
                    if self.dev.dirty_log_enabled {
                        self.dev.monitor_dirty_pages.extend(outcome.dirty_pages);
                    }
                    self.deliver_virtio_irq(
                        pv::VIRTIO_SLOT_CONSOLE,
                        VIRTIO_CONSOLE_IRQ,
                        status,
                        outcome.irq_level,
                        false,
                    )?;
                    self.dev.virtio_console_pending = con_pending;
                }
                Ok(None)
            }
            pv::VIRTIO_SLOT_RNG => {
                if let Some(rng) = self.virtio_rng.as_mut() {
                    let outcome = rng.write_mmio(offset, val as u32, 0, &mut self.dev.ram)?;
                    let status = if self.dev.fast_virtio {
                        rng.take_interrupt_status()
                    } else {
                        0
                    };
                    if self.dev.dirty_log_enabled {
                        self.dev.monitor_dirty_pages.extend(outcome.dirty_pages);
                    }
                    self.deliver_virtio_irq(
                        pv::VIRTIO_SLOT_RNG,
                        VIRTIO_RNG_IRQ,
                        status,
                        outcome.irq_level,
                        false,
                    )?;
                }
                Ok(None)
            }
            pv::VIRTIO_SLOT_ROOT_BLK => {
                if let (Some(blk), Some(backing)) = (
                    self.virtio_root_blk.as_mut(),
                    self.root_blk_backing.as_deref(),
                ) {
                    let outcome = if offset == virtio_mmio::REG_QUEUE_NOTIFY {
                        blk.notify_queue_ro(
                            val as u32,
                            sync && self.dev.fast_virtio,
                            backing,
                            0,
                            &mut self.dev.ram,
                        )?
                    } else {
                        blk.write_mmio_ro(offset, val as u32, backing, 0, &mut self.dev.ram)?
                    };
                    let status = if self.dev.fast_virtio {
                        blk.take_interrupt_status()
                    } else {
                        0
                    };
                    if self.dev.dirty_log_enabled {
                        self.dev.monitor_dirty_pages.extend(outcome.dirty_pages);
                    }
                    self.deliver_virtio_irq(
                        pv::VIRTIO_SLOT_ROOT_BLK,
                        VIRTIO_ROOT_BLK_IRQ,
                        status,
                        outcome.irq_level,
                        false,
                    )?;
                }
                Ok(None)
            }
            _ => Ok(None),
        }
    }

    /// Handles a fast-path `PORT_VIRTIO_NOTIFY` PIO write (`(slot << 16) |
    /// queue_idx | sync_bit`).
    fn handle_virtio_notify(&mut self, raw: u32, obs: &mut dyn Observer) -> Result<Option<u16>> {
        let sync = (raw & pv::VIRTIO_NOTIFY_SYNC) != 0;
        let slot = (raw >> 16) & 0xff;
        let qidx = u64::from(raw & 0xffff);
        if profile_stats::enabled() {
            let c = match slot {
                pv::VIRTIO_SLOT_FS => &profile_stats::STATS.exit_virtio_fs,
                pv::VIRTIO_SLOT_VSOCK => &profile_stats::STATS.exit_virtio_vsock,
                pv::VIRTIO_SLOT_NET => &profile_stats::STATS.exit_virtio_net,
                pv::VIRTIO_SLOT_BLK | pv::VIRTIO_SLOT_ROOT_BLK => &profile_stats::STATS.exit_virtio_blk,
                pv::VIRTIO_SLOT_CONSOLE => &profile_stats::STATS.exit_virtio_console,
                pv::VIRTIO_SLOT_RNG => &profile_stats::STATS.exit_virtio_rng,
                _ => &profile_stats::STATS.exit_port_other_io,
            };
            profile_stats::add(c, 1);
        }
        self.write_virtio_slot(slot, virtio_mmio::REG_QUEUE_NOTIFY, qidx, sync, obs)
    }

    pub fn deliver_vsock_response(&mut self, conn_id: u64, resp_bytes: Vec<u8>) -> Result<()> {
        let Some(vsock) = self.virtio_vsock.as_mut() else {
            return Ok(());
        };
        let outcome = vsock.push_http_response(conn_id, resp_bytes, 0, &mut self.dev.ram)?;
        let status = if self.dev.fast_virtio {
            vsock.take_interrupt_status()
        } else {
            0
        };
        if self.dev.dirty_log_enabled {
            self.dev.monitor_dirty_pages.extend(outcome.dirty_pages);
        }
        if self.dev.fast_virtio {
            self.deliver_virtio_irq(
                pv::VIRTIO_SLOT_VSOCK,
                VIRTIO_VSOCK_IRQ,
                status,
                false,
                outcome.woke,
            )?;
        } else if outcome.irq_level {
            self.deliver_virtio_irq(
                pv::VIRTIO_SLOT_VSOCK,
                VIRTIO_VSOCK_IRQ,
                0,
                true,
                false,
            )?;
        }
        if outcome.woke {
            self.dev.idle = false;
        }
        Ok(())
    }

    /// Enables or clears a deterministic `virtio-blk` stall (`FaultKind::StallDisk`).
    /// When clearing a stall with `drain = true`, drains any queued requests,
    /// applies accumulated disk latency, and delivers `INT_VRING` so blocked
    /// guest I/O threads wake deterministically. Returns `Err((irreversible, e))`
    /// where `irreversible == true` whenever guest-visible writes, clock
    /// advancement, or IRQs already committed before the failure so callers can
    /// poison the cluster fail-closed.
    /// With `drain = false` (used on an exited VM), only clears the stall flag.
    pub fn set_disk_stalled(
        &mut self,
        stalled: bool,
        drain: bool,
    ) -> std::result::Result<(), (bool, anyhow::Error)> {
        let Some(blk) = self.virtio_blk.as_mut() else {
            if stalled {
                return Err((
                    false,
                    anyhow::anyhow!("node does not have a writable virtio-blk device attached"),
                ));
            }
            return Ok(());
        };
        if !stalled && !drain {
            blk.force_stalled_flag(false);
            return Ok(());
        }
        let prev_stalled = blk.is_stalled();
        let (outcome, drain_err) =
            match blk.set_stalled(stalled, self.dev.disk.as_ref(), 0, &mut self.dev.ram) {
                Ok(outcome) => (outcome, None),
                Err((outcome, err)) => (outcome, Some(err)),
            };
        let irreversible = outcome.completed > 0 || outcome.delay_ns > 0;
        let fast_status = if self.dev.fast_virtio {
            blk.peek_interrupt_status()
        } else {
            0
        };
        if self.dev.dirty_log_enabled {
            self.dev.monitor_dirty_pages.extend(outcome.dirty_pages);
        }
        if outcome.delay_ns > 0 {
            let delay_res = (|| -> Result<()> {
                self.dev.sync_shared_timer()?;
                let target_local = self.dev.clock.now.saturating_add(outcome.delay_ns);
                self.advance_idle_to(target_local)
            })();
            if let Err(e) = delay_res {
                if let Some(blk) = self.virtio_blk.as_mut() {
                    blk.force_stalled_flag(prev_stalled);
                }
                return Err((irreversible, e));
            }
        }
        let need_fast_irq = self.dev.fast_virtio && fast_status != 0;
        let need_legacy_irq = !self.dev.fast_virtio && outcome.irq_level;
        if outcome.completed > 0 || need_fast_irq || need_legacy_irq {
            let irq_res = if need_fast_irq {
                self.deliver_virtio_irq(pv::VIRTIO_SLOT_BLK, VIRTIO_BLK_IRQ, fast_status, false, true)
            } else if need_legacy_irq {
                self.deliver_virtio_irq(pv::VIRTIO_SLOT_BLK, VIRTIO_BLK_IRQ, 0, true, true)
            } else {
                Ok(())
            };
            if let Err(e) = irq_res {
                if let Some(blk) = self.virtio_blk.as_mut() {
                    blk.force_stalled_flag(prev_stalled);
                }
                return Err((irreversible, e));
            }
            if need_fast_irq
                && let Some(blk) = self.virtio_blk.as_mut()
            {
                blk.clear_interrupt_status(fast_status);
            }
            self.dev.idle = false;
        }
        if let Some(e) = drain_err {
            return Err((irreversible, e));
        }
        Ok(())
    }

    /// Delivers one inbound Ethernet frame to the guest's RX ring and raises
    /// `PENDING_NET`. Returns `Ok(false)` if the guest's RX ring is currently
    /// full or the guest has not completed `PORT_SETUP` yet.
    pub fn deliver_rx_frame(&mut self, frame: &[u8]) -> Result<bool> {
        if let Some(vnet) = self.virtio_net.as_mut() {
            let (delivered, outcome) = vnet.push_rx_frame(frame, 0, &mut self.dev.ram)?;
            let status = if self.dev.fast_virtio {
                vnet.take_interrupt_status()
            } else {
                0
            };
            if self.dev.dirty_log_enabled {
                self.dev.monitor_dirty_pages.extend(outcome.dirty_pages);
            }
            if self.dev.fast_virtio {
                self.deliver_virtio_irq(pv::VIRTIO_SLOT_NET, VIRTIO_NET_IRQ, status, false, true)?;
            } else if outcome.irq_level {
                self.deliver_virtio_irq(pv::VIRTIO_SLOT_NET, VIRTIO_NET_IRQ, 0, true, true)?;
            }
            return Ok(delivered);
        }
        let (Some(shared), Some(ring)) = (self.dev.shared, self.dev.net_rx_ring) else {
            return Ok(false);
        };
        let slots = self.dev.net_rx_slots;
        if slots == 0 || frame.len() > pv::NET_FRAME_MAX {
            return Ok(false);
        }
        let mut prod_b = [0u8; 4];
        let mut cons_b = [0u8; 4];
        self.dev
            .ram
            .read(shared + pv::SHARED_NET_RX_PROD, &mut prod_b)?;
        self.dev
            .ram
            .read(shared + pv::SHARED_NET_RX_CONS, &mut cons_b)?;
        let prod = u32::from_le_bytes(prod_b);
        let cons = u32::from_le_bytes(cons_b);
        if prod.wrapping_sub(cons) >= slots {
            return Ok(false);
        }
        let slot_idx = u64::from(prod % slots);
        let slot_addr = ring + slot_idx * pv::NET_SLOT_SIZE as u64;
        self.dev
            .ram
            .write(slot_addr, &(frame.len() as u32).to_le_bytes())?;
        self.dev.ram.write(slot_addr + 4, frame)?;
        let next_prod = prod.wrapping_add(1);
        self.dev
            .ram
            .write(shared + pv::SHARED_NET_RX_PROD, &next_prod.to_le_bytes())?;

        // Track pages modified directly by the monitor so delta keyframes
        // capture them even though KVM's dirty log only tracks guest writes.
        if self.dirty_log == DirtyLog::On {
            let first_page = (slot_addr as usize) / PAGE_SIZE;
            let last_page =
                ((slot_addr as usize) + 4 + frame.len().saturating_sub(1)) / PAGE_SIZE;
            for p in first_page..=last_page {
                self.dev.monitor_dirty_pages.insert(p);
                self.checkpoints.since.insert(p as u32);
            }
        }

        self.dev.net_rx_pending = !self.inject(pv::PENDING_NET)?;
        self.dev.idle = false;
        Ok(true)
    }

    /// Reads the current paravirtual framebuffer (`XRGB8888`, `bgr0` byte order)
    /// directly from guest RAM, if the guest has initialized `/dev/fb0`.
    pub fn read_framebuffer(&self) -> Result<Option<(FramebufferInfo, Vec<u8>)>> {
        if let Some(gpu) = self.virtio_gpu.as_ref() {
            return Ok(Some(gpu.read_framebuffer()));
        }
        self.dev.read_framebuffer()
    }

    /// Injects deterministic Linux `evdev` HID events into the guest's
    /// `virtio-input` rings (or `falsim_shared.hid_ring` fallback).
    pub fn send_hid_events(&mut self, events: &[net::HidEvent]) -> Result<()> {
        if events.is_empty() {
            return Ok(());
        }
        if self.virtio_input_ptr.is_some() || self.virtio_input_kbd.is_some() {
            if let Some(ptr) = self.virtio_input_ptr.as_mut() {
                let ptr_evs = ptr.filter_batch(events);
                if !ptr_evs.is_empty() {
                    let outcome = ptr.push_events(&ptr_evs, 0, &mut self.dev.ram)?;
                    let status = if self.dev.fast_virtio {
                        ptr.take_interrupt_status()
                    } else {
                        0
                    };
                    if self.dev.dirty_log_enabled {
                        self.dev.monitor_dirty_pages.extend(outcome.dirty_pages);
                    }
                    if self.dev.fast_virtio {
                        self.deliver_virtio_irq(
                            pv::VIRTIO_SLOT_INPUT_PTR,
                            VIRTIO_INPUT_PTR_IRQ,
                            status,
                            false,
                            false,
                        )?;
                    } else if outcome.irq_level {
                        self.deliver_virtio_irq(
                            pv::VIRTIO_SLOT_INPUT_PTR,
                            VIRTIO_INPUT_PTR_IRQ,
                            0,
                            true,
                            false,
                        )?;
                    }
                }
            }
            if let Some(kbd) = self.virtio_input_kbd.as_mut() {
                let kbd_evs = kbd.filter_batch(events);
                if !kbd_evs.is_empty() {
                    let outcome = kbd.push_events(&kbd_evs, 0, &mut self.dev.ram)?;
                    let status = if self.dev.fast_virtio {
                        kbd.take_interrupt_status()
                    } else {
                        0
                    };
                    if self.dev.dirty_log_enabled {
                        self.dev.monitor_dirty_pages.extend(outcome.dirty_pages);
                    }
                    if self.dev.fast_virtio {
                        self.deliver_virtio_irq(
                            pv::VIRTIO_SLOT_INPUT_KBD,
                            VIRTIO_INPUT_KBD_IRQ,
                            status,
                            false,
                            false,
                        )?;
                    } else if outcome.irq_level {
                        self.deliver_virtio_irq(
                            pv::VIRTIO_SLOT_INPUT_KBD,
                            VIRTIO_INPUT_KBD_IRQ,
                            0,
                            true,
                            false,
                        )?;
                    }
                }
            }
            self.dev.idle = false;
            return Ok(());
        }
        let shared = self.dev.push_hid_events(events)?;
        if self.dirty_log == DirtyLog::On
            && let Some(off) = shared.checked_sub(RAM_BASE)
        {
            let page = (off as usize) / PAGE_SIZE;
            self.dev.monitor_dirty_pages.insert(page);
            self.checkpoints.since.insert(page as u32);
        }
        let _ = self.inject(pv::PENDING_HID)?;
        self.dev.idle = false;
        Ok(())
    }

    /// Immediately injects `data` into the guest's `/dev/falsim-console`
    /// buffer and wakes the node if it is idle (used by interactive clusters
    /// to dispatch deterministic commands into a running or restored guest).
    pub fn send_console_input(&mut self, data: &[u8]) -> Result<()> {
        if data.is_empty() {
            return Ok(());
        }
        if let Some(con) = self.virtio_console.as_mut() {
            let outcome = con.push_input(data, 0, &mut self.dev.ram)?;
            let status = if self.dev.fast_virtio {
                con.take_interrupt_status()
            } else {
                0
            };
            let con_pending = con.irq_pending();
            if self.dirty_log == DirtyLog::On {
                for &page in &outcome.dirty_pages {
                    self.dev.monitor_dirty_pages.insert(page);
                    self.checkpoints.since.insert(page as u32);
                }
            }
            if self.dev.fast_virtio {
                self.deliver_virtio_irq(
                    pv::VIRTIO_SLOT_CONSOLE,
                    VIRTIO_CONSOLE_IRQ,
                    status,
                    false,
                    false,
                )?;
            } else if outcome.irq_level {
                self.deliver_virtio_irq(
                    pv::VIRTIO_SLOT_CONSOLE,
                    VIRTIO_CONSOLE_IRQ,
                    0,
                    true,
                    false,
                )?;
            }
            self.dev.virtio_console_pending = con_pending;
            self.dev.idle = false;
            return Ok(());
        }
        if data.len() > pv::INPUT_MAX {
            bail!(
                "console input of {} bytes exceeds limit of {} bytes",
                data.len(),
                pv::INPUT_MAX
            );
        }
        let shared = self
            .dev
            .shared
            .context("the VM has not finished booting; cannot send console input")?;
        let mut len = [0u8; 4];
        self.dev.ram.read(shared + pv::SHARED_INPUT_LEN, &mut len)?;
        if u32::from_le_bytes(len) != 0 {
            bail!("previous console input has not been drained by the guest yet");
        }
        self.dev.ram.write(shared + pv::SHARED_INPUT, data)?;
        self.dev
            .ram
            .write(shared + pv::SHARED_INPUT_LEN, &(data.len() as u32).to_le_bytes())?;
        let _ = self.inject(pv::PENDING_INPUT)?;
        self.dev.idle = false;
        Ok(())
    }

    /// Advances an idle cluster node's local clock to `target_local_ns`,
    /// refreshes `SHARED_NOW`, and injects `PENDING_TIMER` if its armed timer
    /// is now due.
    pub fn advance_idle_to(&mut self, target_local_ns: u64) -> Result<()> {
        if target_local_ns > self.dev.clock.now {
            self.dev.clock.now = target_local_ns;
        }
        if let Some(shared) = self.dev.shared {
            let now = self.dev.clock.now.to_le_bytes();
            self.dev.ram_write(shared + pv::SHARED_NOW, &now)?;
        }
        if self.dev.clock.due() {
            if self.inject(pv::PENDING_TIMER)? {
                self.dev.clock.deadline = None;
            }
            self.dev.idle = false;
        }
        Ok(())
    }

    /// Whether the guest is currently idle (waiting on timer or network).
    pub fn is_idle(&self) -> bool {
        self.dev.idle
    }

    /// Sets the guest's idle flag (used when restoring a cluster keyframe).
    pub(crate) fn set_idle(&mut self, idle: bool, net_rx_pending: bool) {
        self.dev.idle = idle;
        self.dev.net_rx_pending = net_rx_pending;
    }

    /// Whether an RX interrupt is pending re-delivery.
    pub(crate) fn net_rx_pending(&self) -> bool {
        self.dev.net_rx_pending
    }

    pub(crate) fn net_rx_ready(&self) -> bool {
        if let Some(vnet) = self.virtio_net.as_ref() {
            vnet.rx_ready()
        } else {
            self.dev.net_rx_slots > 0
        }
    }

    pub(crate) fn net_accepts_tso4(&self) -> bool {
        self.virtio_net
            .as_ref()
            .is_some_and(virtio_net::VirtioNet::accepts_tso4_rx)
    }

    /// The armed local timer deadline in guest virtual nanoseconds, if any.
    pub fn timer_deadline(&self) -> Option<u64> {
        self.dev.clock.deadline
    }

    /// The reason the machine stopped, if it has stopped.
    pub fn stopped(&self) -> Option<Stop> {
        self.dev.stop
    }

    /// Sets the machine's initial virtual clock (for cluster clock skew).
    pub fn set_initial_now(&mut self, now: u64) -> Result<()> {
        self.dev.clock.now = now;
        if let Some(shared) = self.dev.shared {
            self.dev
                .ram
                .write(shared + pv::SHARED_NOW, &now.to_le_bytes())?;
        }
        Ok(())
    }

    /// Runs once, up to the first of `bounds`.
    fn run_attempt(&mut self, bounds: Bounds, obs: &mut dyn Observer) -> Result<Outcome> {
        self.resume_counting()?;
        self.interrupt.entered();
        let outcome = self.run_counted(bounds, obs);
        self.interrupt.left();
        let paused = self.pause_counting();
        let outcome = outcome?;
        paused?;
        Ok(outcome)
    }

    /// A way for another thread to stop this machine's run between two
    /// instructions: `run` then returns [`Outcome::Interrupted`].
    pub fn interrupter(&self) -> Interrupter {
        Interrupter(self.interrupt.clone())
    }

    /// Resume counting on the vCPU thread. The run loop arms the overflow.
    fn resume_counting(&mut self) -> Result<()> {
        if let Some((counter, _)) = &self.pmu {
            counter.resume()?;
        }
        if let Some(work) = &self.work {
            work.counter.resume()?;
        }
        Ok(())
    }

    /// Stops the counters until the machine runs again, the overflow
    /// with them, so neither counts another machine's guest.
    fn pause_counting(&mut self) -> Result<()> {
        if let Some((counter, _)) = &self.pmu {
            counter.pause()?;
        }
        if let Some(work) = &mut self.work {
            work.counter.pause()?;
            work.overflow.disarm()?;
        }
        self.branch_interrupt_disarmed();
        self.fixed_disarmed();
        self.release_walk()
    }

    fn run_counted(&mut self, bounds: Bounds, obs: &mut dyn Observer) -> Result<Outcome> {
        let Bounds {
            step: until,
            now: until_ns,
            allow_idle_skip,
            refresh,
        } = bounds;
        self.skipped.clear();
        if let Some(stop) = self.dev.stop {
            return Ok(Outcome::Stopped(stop));
        }
        if until.is_some_and(|u| u <= self.dev.step) {
            return Ok(Outcome::Paused);
        }
        if self.dev.cluster_mode && self.dev.idle {
            return Ok(Outcome::Idle);
        }
        if until_ns.is_some_and(|h| self.dev.clock.now >= h) {
            return Ok(Outcome::Paused);
        }

        // A deadline is watched only while this thread is in here, so no
        // signal reaches it once it has left.
        let watchdog = self.deadline.clone().map(watchdog::Watchdog::start);
        let expired = watchdog.as_ref().map(|w| w.expired());
        self.last_exit = std::time::Instant::now();

        if let (ClockSource::Branches(event), None) = (self.config.clock, &self.work) {
            self.work = Some(Work::open(event, self.work_base)?);
        }

        loop {
            if expired
                .as_ref()
                .is_some_and(|e| e.load(std::sync::atomic::Ordering::Relaxed))
            {
                let stop = Stop::TimedOut(self.stall()?);
                self.dev.stop = Some(stop);
                self.dev.end_trace(stop, obs)?;
                return Ok(Outcome::Stopped(stop));
            }
            if let Some(stop) = self.dev.stall_if_idle(obs)? {
                return Ok(Outcome::Stopped(stop));
            }
            let target = self.aim_preemption()?;
            if let Some(stop) = self.close_in_on_branches()? {
                return Ok(Outcome::Debug(stop));
            }
            // An interruption asked for before the guest runs, or while
            // the machine was between runs.
            if self.interrupt.take() {
                return Ok(Outcome::Interrupted);
            }
            self.step_across_the_boundary()?;

            // The port of a counted exit; MMIO exits count under MMIO_PORT.
            const MMIO_PORT: u16 = 0xffff;
            let mut debug_stop = None;
            let prof = profile_stats::enabled();
            let t_vcpu = prof.then(std::time::Instant::now);
            self.checkpoints.guest_ran_since_sync = true;
            let run_res = self.vcpu.run();
            if let Some(t) = t_vcpu {
                profile_stats::add(&profile_stats::STATS.vcpu_run_calls, 1);
                profile_stats::add(
                    &profile_stats::STATS.vcpu_run_ns,
                    t.elapsed().as_nanos() as u64,
                );
            }
            let t_exit = prof.then(std::time::Instant::now);
            // A retry resumes with the same observer. Check a missed
            // interrupt before a port access can write to the trace.
            if let (Some(target), Some(work)) = (target, &self.work)
                && matches!(
                    run_res,
                    Ok(VcpuExit::IoOut(..)
                        | VcpuExit::IoIn(..)
                        | VcpuExit::MmioRead(..)
                        | VcpuExit::MmioWrite(..))
                )
            {
                let count = work.count()?;
                if count >= target {
                    return Err(Skid {
                        step: self.dev.step + 1,
                        past: count - target,
                    }
                    .into());
                }
            }
            let counted = match run_res {
                // Each step takes the read and write records the guest
                // buffered before it, ahead of what the step itself
                // records.
                Ok(exit) => match exit {
                    VcpuExit::IoOut(port, data) => {
                        if port == pv::PORT_VIRTIO_NOTIFY {
                            let raw = port_value(data);
                            self.handle_virtio_notify(raw, obs)?
                        } else {
                            if prof {
                                match port {
                                    pv::PORT_EMIT => {
                                        profile_stats::add(&profile_stats::STATS.exit_port_emit, 1)
                                    }
                                    pv::PORT_TIMER => {
                                        profile_stats::add(&profile_stats::STATS.exit_port_timer, 1)
                                    }
                                    pv::PORT_IDLE => {
                                        profile_stats::add(&profile_stats::STATS.exit_port_idle, 1)
                                    }
                                    _ => {
                                        profile_stats::add(
                                            &profile_stats::STATS.exit_port_other_io,
                                            1,
                                        )
                                    }
                                }
                            }
                            self.dev.step += 1;
                            self.dev.drain_io(obs)?;
                            let t_hdl = prof.then(std::time::Instant::now);
                            self.dev.io_out(port, data, obs)?;
                            if let Some(t) = t_hdl {
                                profile_stats::add(
                                    &profile_stats::STATS.io_handler_ns,
                                    t.elapsed().as_nanos() as u64,
                                );
                            }
                            Some(port)
                        }
                    }
                    VcpuExit::IoIn(port, data) => {
                        if prof {
                            match port {
                                pv::PORT_CLOCK => {
                                    profile_stats::add(&profile_stats::STATS.exit_port_clock, 1)
                                }
                                _ => {
                                    profile_stats::add(&profile_stats::STATS.exit_port_other_io, 1)
                                }
                            }
                        }
                        self.dev.step += 1;
                        self.dev.drain_io(obs)?;
                        let t_hdl = prof.then(std::time::Instant::now);
                        self.dev.io_in(port, data)?;
                        if let Some(t) = t_hdl {
                            profile_stats::add(
                                &profile_stats::STATS.io_handler_ns,
                                t.elapsed().as_nanos() as u64,
                            );
                        }
                        Some(port)
                    }
                    VcpuExit::MmioRead(addr, data) => {
                        if prof {
                            let c = if (VIRTIO_FS_MMIO_BASE
                                ..VIRTIO_FS_MMIO_BASE + VIRTIO_FS_MMIO_SIZE)
                                .contains(&addr)
                            {
                                &profile_stats::STATS.exit_virtio_fs
                            } else if (VIRTIO_VSOCK_MMIO_BASE
                                ..VIRTIO_VSOCK_MMIO_BASE + VIRTIO_VSOCK_MMIO_SIZE)
                                .contains(&addr)
                            {
                                &profile_stats::STATS.exit_virtio_vsock
                            } else if (VIRTIO_NET_MMIO_BASE
                                ..VIRTIO_NET_MMIO_BASE + VIRTIO_NET_MMIO_SIZE)
                                .contains(&addr)
                            {
                                &profile_stats::STATS.exit_virtio_net
                            } else if (VIRTIO_BLK_MMIO_BASE
                                ..VIRTIO_BLK_MMIO_BASE + VIRTIO_BLK_MMIO_SIZE)
                                .contains(&addr)
                                || (VIRTIO_ROOT_BLK_MMIO_BASE
                                    ..VIRTIO_ROOT_BLK_MMIO_BASE + VIRTIO_ROOT_BLK_MMIO_SIZE)
                                    .contains(&addr)
                            {
                                &profile_stats::STATS.exit_virtio_blk
                            } else if (VIRTIO_CONSOLE_MMIO_BASE
                                ..VIRTIO_CONSOLE_MMIO_BASE + VIRTIO_CONSOLE_MMIO_SIZE)
                                .contains(&addr)
                            {
                                &profile_stats::STATS.exit_virtio_console
                            } else if (VIRTIO_RNG_MMIO_BASE
                                ..VIRTIO_RNG_MMIO_BASE + VIRTIO_RNG_MMIO_SIZE)
                                .contains(&addr)
                            {
                                &profile_stats::STATS.exit_virtio_rng
                            } else {
                                &profile_stats::STATS.exit_mmio_other
                            };
                            profile_stats::add(c, 1);
                        }
                        if (VIRTIO_FS_MMIO_BASE..VIRTIO_FS_MMIO_BASE + VIRTIO_FS_MMIO_SIZE)
                            .contains(&addr)
                            && let Some(vfs) = self.virtio_fs.as_ref()
                        {
                            let offset = (addr - VIRTIO_FS_MMIO_BASE) as u16;
                            let val = vfs.read(offset, data.len());
                            let bytes = val.to_le_bytes();
                            let n = data.len().min(bytes.len());
                            data[..n].copy_from_slice(&bytes[..n]);
                            None
                        } else if (VIRTIO_VSOCK_MMIO_BASE
                            ..VIRTIO_VSOCK_MMIO_BASE + VIRTIO_VSOCK_MMIO_SIZE)
                            .contains(&addr)
                            && let Some(vsock) = self.virtio_vsock.as_ref()
                        {
                            let offset = (addr - VIRTIO_VSOCK_MMIO_BASE) as u16;
                            let val = vsock.read(offset, data.len());
                            let bytes = val.to_le_bytes();
                            let n = data.len().min(bytes.len());
                            data[..n].copy_from_slice(&bytes[..n]);
                            None
                        } else if (VIRTIO_NET_MMIO_BASE
                            ..VIRTIO_NET_MMIO_BASE + VIRTIO_NET_MMIO_SIZE)
                            .contains(&addr)
                            && let Some(net) = self.virtio_net.as_ref()
                        {
                            let offset = (addr - VIRTIO_NET_MMIO_BASE) as u16;
                            let val = net.read(offset, data.len());
                            let bytes = val.to_le_bytes();
                            let n = data.len().min(bytes.len());
                            data[..n].copy_from_slice(&bytes[..n]);
                            None
                        } else if (VIRTIO_GPU_MMIO_BASE
                            ..VIRTIO_GPU_MMIO_BASE + VIRTIO_GPU_MMIO_SIZE)
                            .contains(&addr)
                            && let Some(gpu) = self.virtio_gpu.as_ref()
                        {
                            let offset = (addr - VIRTIO_GPU_MMIO_BASE) as u16;
                            let val = gpu.read(offset, data.len());
                            let bytes = val.to_le_bytes();
                            let n = data.len().min(bytes.len());
                            data[..n].copy_from_slice(&bytes[..n]);
                            None
                        } else if (VIRTIO_INPUT_PTR_MMIO_BASE
                            ..VIRTIO_INPUT_PTR_MMIO_BASE + VIRTIO_INPUT_PTR_MMIO_SIZE)
                            .contains(&addr)
                            && let Some(ptr) = self.virtio_input_ptr.as_ref()
                        {
                            let offset = (addr - VIRTIO_INPUT_PTR_MMIO_BASE) as u16;
                            let val = ptr.read(offset, data.len());
                            let bytes = val.to_le_bytes();
                            let n = data.len().min(bytes.len());
                            data[..n].copy_from_slice(&bytes[..n]);
                            None
                        } else if (VIRTIO_INPUT_KBD_MMIO_BASE
                            ..VIRTIO_INPUT_KBD_MMIO_BASE + VIRTIO_INPUT_KBD_MMIO_SIZE)
                            .contains(&addr)
                            && let Some(kbd) = self.virtio_input_kbd.as_ref()
                        {
                            let offset = (addr - VIRTIO_INPUT_KBD_MMIO_BASE) as u16;
                            let val = kbd.read(offset, data.len());
                            let bytes = val.to_le_bytes();
                            let n = data.len().min(bytes.len());
                            data[..n].copy_from_slice(&bytes[..n]);
                            None
                        } else if (VIRTIO_BLK_MMIO_BASE
                            ..VIRTIO_BLK_MMIO_BASE + VIRTIO_BLK_MMIO_SIZE)
                            .contains(&addr)
                            && let Some(blk) = self.virtio_blk.as_ref()
                        {
                            let val =
                                blk.read_mmio((addr - VIRTIO_BLK_MMIO_BASE) as u16, data.len());
                            let bytes = val.to_le_bytes();
                            let n = data.len().min(bytes.len());
                            data[..n].copy_from_slice(&bytes[..n]);
                            None
                        } else if (VIRTIO_ROOT_BLK_MMIO_BASE
                            ..VIRTIO_ROOT_BLK_MMIO_BASE + VIRTIO_ROOT_BLK_MMIO_SIZE)
                            .contains(&addr)
                            && let Some(blk) = self.virtio_root_blk.as_ref()
                        {
                            let val = blk.read_mmio(
                                (addr - VIRTIO_ROOT_BLK_MMIO_BASE) as u16,
                                data.len(),
                            );
                            let bytes = val.to_le_bytes();
                            let n = data.len().min(bytes.len());
                            data[..n].copy_from_slice(&bytes[..n]);
                            None
                        } else if (VIRTIO_CONSOLE_MMIO_BASE
                            ..VIRTIO_CONSOLE_MMIO_BASE + VIRTIO_CONSOLE_MMIO_SIZE)
                            .contains(&addr)
                            && let Some(con) = self.virtio_console.as_ref()
                        {
                            let val = con
                                .read_mmio((addr - VIRTIO_CONSOLE_MMIO_BASE) as u16, data.len());
                            let bytes = val.to_le_bytes();
                            let n = data.len().min(bytes.len());
                            data[..n].copy_from_slice(&bytes[..n]);
                            None
                        } else if (VIRTIO_RNG_MMIO_BASE
                            ..VIRTIO_RNG_MMIO_BASE + VIRTIO_RNG_MMIO_SIZE)
                            .contains(&addr)
                            && let Some(rng) = self.virtio_rng.as_ref()
                        {
                            let val =
                                rng.read_mmio((addr - VIRTIO_RNG_MMIO_BASE) as u16, data.len());
                            let bytes = val.to_le_bytes();
                            let n = data.len().min(bytes.len());
                            data[..n].copy_from_slice(&bytes[..n]);
                            None
                        } else {
                            self.dev.step += 1;
                            self.dev.drain_io(obs)?;
                            data.fill(0xff);
                            Some(MMIO_PORT)
                        }
                    }
                    VcpuExit::MmioWrite(addr, data) => {
                        if prof {
                            let c = if (VIRTIO_FS_MMIO_BASE
                                ..VIRTIO_FS_MMIO_BASE + VIRTIO_FS_MMIO_SIZE)
                                .contains(&addr)
                            {
                                &profile_stats::STATS.exit_virtio_fs
                            } else if (VIRTIO_VSOCK_MMIO_BASE
                                ..VIRTIO_VSOCK_MMIO_BASE + VIRTIO_VSOCK_MMIO_SIZE)
                                .contains(&addr)
                            {
                                &profile_stats::STATS.exit_virtio_vsock
                            } else if (VIRTIO_NET_MMIO_BASE
                                ..VIRTIO_NET_MMIO_BASE + VIRTIO_NET_MMIO_SIZE)
                                .contains(&addr)
                            {
                                &profile_stats::STATS.exit_virtio_net
                            } else if (VIRTIO_BLK_MMIO_BASE
                                ..VIRTIO_BLK_MMIO_BASE + VIRTIO_BLK_MMIO_SIZE)
                                .contains(&addr)
                                || (VIRTIO_ROOT_BLK_MMIO_BASE
                                    ..VIRTIO_ROOT_BLK_MMIO_BASE + VIRTIO_ROOT_BLK_MMIO_SIZE)
                                    .contains(&addr)
                            {
                                &profile_stats::STATS.exit_virtio_blk
                            } else if (VIRTIO_CONSOLE_MMIO_BASE
                                ..VIRTIO_CONSOLE_MMIO_BASE + VIRTIO_CONSOLE_MMIO_SIZE)
                                .contains(&addr)
                            {
                                &profile_stats::STATS.exit_virtio_console
                            } else if (VIRTIO_RNG_MMIO_BASE
                                ..VIRTIO_RNG_MMIO_BASE + VIRTIO_RNG_MMIO_SIZE)
                                .contains(&addr)
                            {
                                &profile_stats::STATS.exit_virtio_rng
                            } else {
                                &profile_stats::STATS.exit_mmio_other
                            };
                            profile_stats::add(c, 1);
                        }
                        let mut buf = [0u8; 8];
                        let n = data.len().min(buf.len());
                        buf[..n].copy_from_slice(&data[..n]);
                        let val = u64::from_le_bytes(buf);
                        if let Some((slot, offset)) = self.virtio_mmio_slot(addr) {
                            self.write_virtio_slot(slot, offset, val, false, obs)?
                        } else {
                            self.dev.step += 1;
                            self.dev.drain_io(obs)?;
                            Some(MMIO_PORT)
                        }
                    }
                    VcpuExit::Shutdown => {
                        self.dev.stop = Some(Stop::TripleFault);
                        None
                    }
                    // A signal to the monitor thread, a counter overflow
                    // among them, or a debug exit: not the guest's doing,
                    // so not a step of its own. A debugger's trap ends the
                    // run for the debugger once the timer has had its say.
                    VcpuExit::Debug(arch) => {
                        debug_stop = self.debug_exit(arch.exception, arch.pc, arch.dr6)?;
                        None
                    }
                    VcpuExit::Intr => {
                        if prof {
                            profile_stats::add(&profile_stats::STATS.exit_intr, 1);
                        }
                        None
                    }
                    VcpuExit::Hlt => bail!("the VM executed HLT; is its kernel built for Falsim?"),
                    other => bail!("unexpected exit at step {}: {other:?}", self.dev.step),
                },
                Err(e) if e.errno() == libc::EINTR || e.errno() == libc::EAGAIN => None,
                Err(e) => return Err(e).context("KVM_RUN"),
            };

            // A machine that stopped ends its trace here, whether a step
            // stopped it, as an exit or a stall does, or no step did, as a
            // triple fault.
            if counted.is_none()
                && let Some(t) = t_exit
            {
                profile_stats::add(
                    &profile_stats::STATS.virtio_mmio_ns,
                    t.elapsed().as_nanos() as u64,
                );
            }
            if let Some(stop) = self.dev.stop {
                self.dev.end_trace(stop, obs)?;
                return Ok(Outcome::Stopped(stop));
            }
            if counted.is_some() && self.deadline.is_some() {
                self.last_exit = std::time::Instant::now();
            }
            let Some(port) = counted else {
                // Deliver a timer before reporting a simultaneous debugger stop.
                let preempted = match target {
                    Some(count) => self.reached_preemption(count, &mut debug_stop)?,
                    None => false,
                };
                if preempted {
                    self.dev.step += 1;
                    self.dev.drain_io(obs)?;
                    self.after_step(Quantum::Skip)?;
                }
                if let Some(stop) = debug_stop {
                    return Ok(Outcome::Debug(stop));
                }
                if preempted
                    && (until.is_some_and(|u| self.dev.step >= u)
                        || until_ns.is_some_and(|h| self.dev.clock.now >= h)
                        || obs.stop()
                        || self.refresh_due(refresh, None))
                {
                    return Ok(Outcome::Paused);
                }
                // A signal pulled the vCPU out of the guest: an
                // interrupter's, which stops the run here, between two
                // instructions, or the watchdog's or the counter's, which
                // the next round of the loop looks at.
                if self.interrupt.take() {
                    return Ok(Outcome::Interrupted);
                }
                continue;
            };
            if self.config.preemption == Preemption::FixedV1 {
                self.reset_preemption()?;
            }
            if let Some(profile) = &mut self.profile {
                // Keyed by the caller, read off the top of the guest stack,
                // for exits made from a small leaf like the clock read.
                let regs = self.vcpu.get_regs()?;
                let mut at = regs.rip;
                if let Ok(t) = self.vcpu.translate_gva(regs.rsp) {
                    let mut ret = [0u8; 8];
                    if t.valid != 0 && self.dev.ram.read(t.physical_address, &mut ret).is_ok() {
                        at = u64::from_le_bytes(ret);
                    }
                }
                *profile.entry((port, at)).or_default() += 1;
            }
            if let Some((counter, hash)) = &mut self.pmu {
                let count = counter.read()?;
                *hash = (*hash ^ count).wrapping_mul(0x100_0000_01b3);
            }
            let t_after = prof.then(std::time::Instant::now);
            self.after_step(Quantum::Add)?;
            if let Some(t) = t_after {
                profile_stats::add(
                    &profile_stats::STATS.after_step_ns,
                    t.elapsed().as_nanos() as u64,
                );
            }
            let t_we = prof.then(std::time::Instant::now);
            self.dev.write_event(obs);
            if let Some(t) = t_we {
                profile_stats::add(
                    &profile_stats::STATS.write_event_ns,
                    t.elapsed().as_nanos() as u64,
                );
            }
            if let Some(frame) = self.dev.tx_pending.take() {
                self.dev.tx_queue.push_back((self.dev.clock.now, frame));
            }

            if self.dev.cluster_mode && self.dev.idle {
                if allow_idle_skip
                    && let (Some(deadline), Some(horizon)) = (self.dev.clock.deadline, until_ns)
                    && deadline < horizon
                {
                    self.advance_idle_to(deadline)?;
                    if until.is_some_and(|u| self.dev.step >= u) || obs.stop() {
                        return Ok(Outcome::Paused);
                    }
                    continue;
                }
                return Ok(Outcome::Idle);
            }

            if until.is_some_and(|u| self.dev.step >= u)
                || until_ns.is_some_and(|h| self.dev.clock.now >= h)
                || obs.stop()
                || self.refresh_due(refresh, Some(port))
            {
                return Ok(Outcome::Paused);
            }
        }
    }

    // Never replay through a console poll. The input stream may have
    // consumed bytes even when the poll returned an empty buffer.
    fn refresh_due(&self, refresh: Option<u64>, port: Option<u16>) -> bool {
        refresh.is_some_and(|limit| {
            self.branches() >= limit
                || (self.dev.input.is_some()
                    && (port == Some(pv::PORT_IDLE)
                        || self.step().is_multiple_of(INPUT_POLL_STEPS)))
        })
    }

    /// Moves time for the step just taken, and sends the interrupt if the
    /// timer is due or the schedule asks for a reschedule here.
    fn after_step(&mut self, quantum: Quantum) -> Result<()> {
        if quantum == Quantum::Add {
            self.dev.clock.tick();
        }
        if let Some(work) = &mut self.work {
            self.dev.clock.now += work.advance()? * PS_PER_BRANCH / 1000;
            work.overflow.disarm()?;
            self.branch_interrupt_disarmed();
        }
        // The guest's scheduler clock reads this without an exit, so it is
        // refreshed at every step.
        if let Some(shared) = self.dev.shared {
            let now = self.dev.clock.now.to_le_bytes();
            self.dev.ram_write(shared + pv::SHARED_NOW, &now)?;
        }
        let mut reasons = 0;
        if self.dev.clock.due() {
            reasons |= pv::PENDING_TIMER;
        }
        if self.dev.schedule.preempt_at(self.dev.step) {
            reasons |= pv::PENDING_PREEMPT;
        }
        if let (Some(ns), Some(shared)) =
            (self.dev.schedule.stall_at(self.dev.step), self.dev.shared)
        {
            self.dev
                .ram
                .write(shared + pv::SHARED_STALL_NS, &(ns as u32).to_le_bytes())?;
            reasons |= pv::PENDING_STALL;
        }
        if let Some(seed) = self.dev.schedule.reseed_at(self.dev.step) {
            let bytes = Schedule::reseed_bytes(seed, self.dev.step);
            if let Some(rng) = self.virtio_rng.as_mut() {
                rng.reseed(&bytes);
            }
            if let Some(shared) = self.dev.shared {
                self.dev.ram.write(shared + pv::SHARED_RESEED, &bytes)?;
                reasons |= pv::PENDING_RESEED;
            }
        }
        if self.dev.inspect {
            reasons |= pv::PENDING_INSPECT;
        }
        if self.dev.input.is_some() && self.deliver_input()? {
            reasons |= pv::PENDING_INPUT;
        }
        if self.dev.net_rx_pending {
            reasons |= pv::PENDING_NET;
        }
        if self.dev.virtio_irq_pending {
            reasons |= pv::PENDING_VIRTIO_FAST;
        }
        if reasons != 0 && self.inject(reasons)? {
            // A timer or a request counts as delivered once the APIC takes
            // it; until then it stays pending and goes again at the next
            // exit.
            if reasons & pv::PENDING_TIMER != 0 {
                self.dev.clock.deadline = None;
            }
            self.dev.inspect = false;
            self.dev.input_sent = false;
            self.dev.net_rx_pending = false;
            self.dev.virtio_irq_pending = false;
        }
        if self.dev.cluster_mode
            && (reasons
                & (pv::PENDING_TIMER
                    | pv::PENDING_NET
                    | pv::PENDING_PREEMPT
                    | pv::PENDING_VIRTIO_FAST)
                != 0)
        {
            self.dev.idle = false;
        }
        Ok(())
    }

    /// Maps `image` into the extras slot, for a fork: the VM sees it as the
    /// slot's persistent memory from the next access on. The host mapping
    /// is replaced in place, and KVM follows host mappings, so the slot
    /// itself does not change.
    pub fn attach_extras(&mut self, image: &std::path::Path) -> Result<()> {
        let slot = self.extras.as_ref().context(
            "this run was recorded without the extras slot; record it again to use --with",
        )?;
        let file =
            std::fs::File::open(image).with_context(|| format!("opening {}", image.display()))?;
        let len = file.metadata()?.len() as usize;
        if len == 0 || len > slot.len() {
            bail!(
                "{} is {len} bytes; the extras slot holds 1 to {} bytes",
                image.display(),
                slot.len()
            );
        }
        // SAFETY: the target range lies inside the slot's own mapping, which
        // this machine owns; MAP_FIXED replaces those pages with the file's.
        let mapped = unsafe {
            libc::mmap(
                slot.host_addr() as *mut libc::c_void,
                len,
                libc::PROT_READ,
                libc::MAP_PRIVATE | libc::MAP_FIXED,
                std::os::fd::AsRawFd::as_raw_fd(&file),
                0,
            )
        };
        if mapped == libc::MAP_FAILED {
            bail!(
                "mapping {}: {}",
                image.display(),
                std::io::Error::last_os_error()
            );
        }
        Ok(())
    }

    /// Gives the VM console input from now on, typed through `input`.
    pub fn set_input(&mut self, input: Box<dyn Input>) {
        self.dev.input = Some(input);
    }

    /// Moves typed bytes into the shared page when the VM has taken the
    /// last ones, checking for new typing every so often while the VM is
    /// busy. True when there is input whose interrupt is still to send.
    fn deliver_input(&mut self) -> Result<bool> {
        if self.dev.step.is_multiple_of(INPUT_POLL_STEPS)
            && let Some(input) = &mut self.dev.input
        {
            let bytes = input.wait(Some(std::time::Duration::ZERO));
            self.dev.typed.extend(bytes);
        }
        if let Some(con) = self.virtio_console.as_mut() {
            if self.dev.typed.is_empty() {
                return Ok(false);
            }
            let room = virtio_console::MAX_RX_QUEUE_BYTES.saturating_sub(con.rx_buffered());
            if room == 0 {
                return Ok(false);
            }
            let n = self.dev.typed.len().min(room);
            let chunk: Vec<u8> = self.dev.typed.drain(..n).collect();
            let outcome = con.push_input(&chunk, 0, &mut self.dev.ram)?;
            let status = if self.dev.fast_virtio {
                con.take_interrupt_status()
            } else {
                0
            };
            let con_pending = con.irq_pending();
            if self.dirty_log == DirtyLog::On {
                for &page in &outcome.dirty_pages {
                    self.dev.monitor_dirty_pages.insert(page);
                    self.checkpoints.since.insert(page as u32);
                }
            }
            if self.dev.fast_virtio {
                self.deliver_virtio_irq(
                    pv::VIRTIO_SLOT_CONSOLE,
                    VIRTIO_CONSOLE_IRQ,
                    status,
                    false,
                    false,
                )?;
            } else if outcome.irq_level {
                self.deliver_virtio_irq(
                    pv::VIRTIO_SLOT_CONSOLE,
                    VIRTIO_CONSOLE_IRQ,
                    0,
                    true,
                    false,
                )?;
            }
            self.dev.virtio_console_pending = con_pending;
            return Ok(false);
        }
        if self.dev.input_sent {
            return Ok(true);
        }
        let Some(shared) = self.dev.shared else {
            return Ok(false);
        };
        if self.dev.typed.is_empty() {
            return Ok(false);
        }

        // The kernel zeroes the length when it has taken the last bytes.
        let mut len = [0u8; 4];
        self.dev.ram.read(shared + pv::SHARED_INPUT_LEN, &mut len)?;
        if u32::from_le_bytes(len) != 0 {
            return Ok(false);
        }
        let n = self.dev.typed.len().min(pv::INPUT_MAX);
        let chunk: Vec<u8> = self.dev.typed.drain(..n).collect();
        self.dev.ram.write(shared + pv::SHARED_INPUT, &chunk)?;
        self.dev
            .ram
            .write(shared + pv::SHARED_INPUT_LEN, &(n as u32).to_le_bytes())?;
        self.dev.input_sent = true;
        Ok(true)
    }

    /// Asks the VM to start an inspection: `/init --inspect` with `args`,
    /// whose answer arrives as records like any process's output. The
    /// interrupt goes out now, so the VM takes it on resuming from this
    /// step, in the task that made this step's exit: the kernel names that
    /// task as the one running, where the next exit may be another task's
    /// or the idle task's. An interrupt the APIC does not accept goes again
    /// at the next exit. Only for machines forked from a run, since the
    /// request is not part of any recording.
    pub fn request_inspection(&mut self, args: &[String]) -> Result<()> {
        let shared = self
            .dev
            .shared
            .context("the VM has not finished booting at this step")?;
        let request = encode_request(args)?;
        self.dev.ram.write(
            shared + pv::SHARED_REQUEST_LEN,
            &(request.len() as u32).to_le_bytes(),
        )?;
        self.dev.ram.write(shared + pv::SHARED_REQUEST, &request)?;
        self.dev.inspect = !self.inject(pv::PENDING_INSPECT)?;
        Ok(())
    }

    /// Records why in the shared page and sends the monitor's interrupt as
    /// an MSI to the one local APIC. False when the guest has no shared page
    /// yet or its APIC is not accepting interrupts.
    pub(crate) fn inject(&mut self, reasons: u32) -> Result<bool> {
        let Some(shared) = self.dev.shared else {
            return Ok(false);
        };
        let at = shared + pv::SHARED_PENDING;
        let mut pending = [0u8; 4];
        self.dev.ram_read(at, &mut pending)?;
        let pending = u32::from_le_bytes(pending) | reasons;
        self.dev.ram_write(at, &pending.to_le_bytes())?;

        let msi = kvm_msi {
            address_lo: APIC_BASE as u32,
            address_hi: 0,
            data: CALLBACK_VECTOR,
            ..Default::default()
        };
        let taken = self.vm.signal_msi(msi)? > 0;
        if taken {
            // An interrupt the APIC holds wakes a guest that said it was
            // idle: it is taken right after the idle exit's port write.
            self.dev.idle = false;
        }
        Ok(taken)
    }
}

impl Devices {
    /// Pushes Linux `evdev` events into `falsim_shared.hid_ring` and returns
    /// the shared page's GPA so the caller can mark it dirty and raise `PENDING_HID`.
    pub(crate) fn push_hid_events(&mut self, events: &[net::HidEvent]) -> Result<u64> {
        let shared = self
            .shared
            .context("the VM has not finished booting; cannot send HID events")?;
        if events.len() > pv::HID_SLOTS as usize {
            bail!(
                "HID batch of {} events exceeds ring capacity of {}",
                events.len(),
                pv::HID_SLOTS
            );
        }
        let mut prod_b = [0u8; 4];
        let mut cons_b = [0u8; 4];
        self.ram_read(shared + pv::SHARED_HID_PROD, &mut prod_b)?;
        self.ram_read(shared + pv::SHARED_HID_CONS, &mut cons_b)?;
        let mut prod = u32::from_le_bytes(prod_b);
        let cons = u32::from_le_bytes(cons_b);
        let used = prod.wrapping_sub(cons);
        if used.saturating_add(events.len() as u32) > pv::HID_SLOTS {
            bail!(
                "guest HID ring is full ({used}/{} used, trying to push {})",
                pv::HID_SLOTS,
                events.len()
            );
        }
        for ev in events {
            let slot = (prod % pv::HID_SLOTS) as u64;
            let mut raw = [0u8; 8];
            raw[0..2].copy_from_slice(&ev.kind.to_le_bytes());
            raw[2..4].copy_from_slice(&ev.code.to_le_bytes());
            raw[4..8].copy_from_slice(&ev.value.to_le_bytes());
            self.ram_write(shared + pv::SHARED_HID_RING + slot * pv::HID_EVENT_SIZE, &raw)?;
            prod = prod.wrapping_add(1);
        }
        self.ram_write(shared + pv::SHARED_HID_PROD, &prod.to_le_bytes())?;
        Ok(shared)
    }

    /// Reads the current paravirtual framebuffer (`XRGB8888`, `bgr0` byte order)
    /// directly from reserved guest RAM, returning `Ok(None)` if display is
    /// disabled on this VM.
    pub(crate) fn read_framebuffer(&self) -> Result<Option<(FramebufferInfo, Vec<u8>)>> {
        let Some(info) = self.fb_region else {
            return Ok(None);
        };
        let mut pixels = vec![0u8; info.size as usize];
        self.ram_read(info.addr, &mut pixels)?;
        Ok(Some((info, pixels)))
    }

    /// Validates restored software branch-counter metadata against staged RAM
    /// before committing live state (shared across snapshot restore and
    /// in-place checkpoint rewind).
    pub(crate) fn validate_swcount_in_ram<F>(
        swcount_enabled: bool,
        ram_len: usize,
        shared: u64,
        trace_flags: u32,
        work_base: u64,
        mut read_ram: F,
    ) -> Result<(Option<u64>, u64)>
    where
        F: FnMut(u64, &mut [u8]) -> Result<()>,
    {
        if !swcount_enabled {
            return Ok((None, 0));
        }
        if trace_flags & pv::TRACE_FLAG_SWCOUNT == 0 {
            bail!(
                "restored snapshot shared page lacks TRACE_FLAG_SWCOUNT for a \
                 software-branch-counted machine"
            );
        }
        let mut buf_b = [0u8; 8];
        let swc_gpa = shared
            .checked_add(pv::SHARED_SWCOUNT_BUF)
            .context("restored snapshot shared swcount_buf offset overflow")?;
        read_ram(swc_gpa, &mut buf_b)?;
        let buf = u64::from_le_bytes(buf_b);
        if buf == 0 || !buf.is_multiple_of(PAGE_SIZE as u64) {
            bail!("restored snapshot has invalid swcount_buf GPA {buf:#x}");
        }
        let Some(off) = buf.checked_sub(RAM_BASE) else {
            bail!("restored snapshot swcount_buf GPA {buf:#x} is below RAM_BASE");
        };
        if off
            .checked_add(PAGE_SIZE as u64)
            .is_none_or(|end| end > ram_len as u64)
        {
            bail!("restored snapshot swcount_buf GPA {buf:#x} exceeds guest RAM");
        }
        let mut flags_b = [0u8; 8];
        read_ram(buf + pv::SWCOUNT_FLAGS, &mut flags_b)?;
        if u64::from_le_bytes(flags_b) & pv::SWCOUNT_FLAG_ACTIVE == 0 {
            bail!("restored snapshot swcount page lacks SWCOUNT_FLAG_ACTIVE");
        }
        let mut retired_b = [0u8; 8];
        read_ram(buf + pv::SWCOUNT_RETIRED, &mut retired_b)?;
        let retired = u64::from_le_bytes(retired_b);
        if retired < work_base {
            bail!(
                "restored snapshot swcount retired branches ({retired}) is behind saved \
                 work_base ({work_base})"
            );
        }
        let mut target_b = [0u8; 8];
        read_ram(buf + pv::SWCOUNT_TARGET, &mut target_b)?;
        Ok((Some(buf), u64::from_le_bytes(target_b)))
    }

    /// Reads `falsim_swcount_page.retired_branches` and advances `clock.now`
    /// by the newly retired branches (`PS_PER_BRANCH` ps per branch).
    #[cfg_attr(not(target_arch = "aarch64"), allow(dead_code, reason = "ARM64 swcount runtime"))]
    pub(crate) fn swcount_sync(&mut self, work_base: &mut u64) -> Result<u64> {
        if !self.swcount_enabled {
            return Ok(0);
        }
        let buf = match self.swcount_buf {
            Some(addr) => addr,
            None => {
                if self.shared.is_none() {
                    return Ok(0);
                }
                bail!("software branch counting is enabled after setup without a valid swcount_buf");
            }
        };
        let mut raw = [0u8; 8];
        self.ram_read(buf + pv::SWCOUNT_RETIRED, &mut raw)?;
        let retired = u64::from_le_bytes(raw);
        let delta = retired.saturating_sub(*work_base);
        if delta > 0 {
            *work_base = retired;
            self.clock.now = self
                .clock
                .now
                .saturating_add(delta.saturating_mul(PS_PER_BRANCH) / 1000);
        }
        Ok(delta)
    }

    /// Writes `falsim_swcount_page.target_branches` before entering guest code
    /// so CPU-bound loops trap back cleanly at `deadline + LATE_BRANCHES` (for
    /// `Preemption::FixedV1`) or at the cluster slice horizon `until_ns`.
    #[cfg_attr(not(target_arch = "aarch64"), allow(dead_code, reason = "ARM64 swcount runtime"))]
    pub(crate) fn swcount_arm_target(
        &mut self,
        work_base: u64,
        preempt_fixed: bool,
        until_ns: Option<u64>,
    ) -> Result<()> {
        const SWC_LATE_BRANCHES: u64 = 10_000_000;
        if !self.swcount_enabled {
            return Ok(());
        }
        let buf = match self.swcount_buf {
            Some(addr) => addr,
            None => {
                if self.shared.is_none() {
                    return Ok(());
                }
                bail!("software branch counting is enabled after setup without a valid swcount_buf");
            }
        };
        let mut target = u64::MAX;
        if preempt_fixed && let Some(deadline) = self.clock.deadline {
            let ns = deadline.saturating_sub(self.clock.now);
            let t = work_base
                .saturating_add(ns.saturating_mul(1000) / PS_PER_BRANCH)
                .saturating_add(SWC_LATE_BRANCHES);
            target = target.min(t);
        }
        if let Some(horizon) = until_ns {
            let ns = horizon.saturating_sub(self.clock.now);
            let branches = (ns.saturating_mul(1000) / PS_PER_BRANCH).max(1);
            target = target.min(work_base.saturating_add(branches));
        }
        if target != self.swcount_target_written {
            self.ram_write(buf + pv::SWCOUNT_TARGET, &target.to_le_bytes())?;
            self.swcount_target_written = target;
        }
        Ok(())
    }

    /// Reads guest RAM at guest physical address `gpa`.
    pub(crate) fn ram_read(&self, gpa: u64, buf: &mut [u8]) -> Result<()> {
        let Some(off) = gpa.checked_sub(RAM_BASE) else {
            bail!("guest physical address {gpa:#x} is below RAM_BASE");
        };
        self.ram.read(off, buf)
    }

    /// Writes guest RAM at guest physical address `gpa`, recording touched
    /// pages in `monitor_dirty_pages` so checkpoints and in-place restores
    /// never miss monitor DMA / RX / shared-page writes.
    pub(crate) fn cov_counter_page_range(&self) -> Option<std::ops::Range<usize>> {
        self.cov_region
            .and_then(|c| c.counter_page_range(RAM_BASE))
    }

    pub(crate) fn is_cov_counter_page(&self, page: usize) -> bool {
        self.cov_counter_page_range()
            .is_some_and(|r| r.contains(&page))
    }

    pub(crate) fn exclude_cov_counter_pages(&self, pages: &mut Vec<usize>) {
        if let Some(range) = self.cov_counter_page_range() {
            pages.retain(|p| !range.contains(p));
        }
    }

    pub(crate) fn ram_write(&mut self, gpa: u64, buf: &[u8]) -> Result<()> {
        let Some(off) = gpa.checked_sub(RAM_BASE) else {
            bail!("guest physical address {gpa:#x} is below RAM_BASE");
        };
        self.ram.write(off, buf)?;
        if self.dirty_log_enabled && !buf.is_empty() {
            let first = (off as usize) / PAGE_SIZE;
            let last = ((off as usize).saturating_add(buf.len() - 1)) / PAGE_SIZE;
            for p in first..=last {
                self.monitor_dirty_pages.insert(p);
            }
        }
        Ok(())
    }

    /// Stops the machine as stalled when the guest's last exit said
    /// nothing is runnable with no timer armed and nothing has been sent
    /// to wake it since: a request still waiting for the APIC goes again
    /// at the exit the guest makes, and one the APIC took is taken right
    /// after that exit. None when the guest can run on.
    pub(crate) fn stall_if_idle(&mut self, obs: &mut dyn Observer) -> Result<Option<Stop>> {
        if !self.idle || self.cluster_mode {
            return Ok(None);
        }
        self.idle = false;
        if self.inspect {
            return Ok(None);
        }
        let stop = Stop::Stalled;
        self.stop = Some(stop);
        self.end_trace(stop, obs)?;
        Ok(Some(stop))
    }

    #[cfg_attr(target_arch = "aarch64", allow(dead_code, reason = "used by x86 KVM port exits and unit tests"))]
    fn io_out(&mut self, port: u16, data: &[u8], obs: &mut dyn Observer) -> Result<()> {
        if port == pv::PORT_COM1 {
            obs.serial(self.step, data[0]);
            return Ok(());
        }
        self.io_out_u64(port, port_value(data) as u64, obs)
    }

    pub(crate) fn io_out_u64(
        &mut self,
        port: u16,
        value: u64,
        obs: &mut dyn Observer,
    ) -> Result<()> {
        match port {
            pv::PORT_EMIT => {
                let mut len = [0u8; 4];
                self.ram.read_gpa(value, &mut len)?;
                let len = u32::from_le_bytes(len) as usize;
                if !(pv::RECORD_HEADER..=pv::RECORD_MAX).contains(&len) {
                    bail!("VM record at step {} has length {len}", self.step);
                }
                self.record_buffer.resize(len, 0);
                self.ram.read_gpa(value, &mut self.record_buffer)?;
                let record = &self.record_buffer;
                // Arm post-mount disk I/O errors as soon as PID 1 reports
                // `Mark::DiskMounted` (right after `mount_disk` succeeds) or
                // `Mark::Start` (fallback for older initrds / raw disks).
                // Note: `record` here is the unstamped 20-byte guest header
                // (`[len:4][kind:2][flags:2][pid:4][tid:4][aux:4][payload...]`).
                if self.disk.is_some()
                    && record.len() >= pv::RECORD_HEADER
                    && u16::from_le_bytes([record[4], record[5]]) == 10
                    && u32::from_le_bytes([record[8], record[9], record[10], record[11]]) == 1
                    && matches!(
                        &record[pv::RECORD_HEADER..],
                        b"falsim-disk-mounted" | b"falsim-start" | b"falsum-start"
                    )
                    && let Some(disk_arc) = self.disk.as_ref()
                    && let Ok(mut disk) = disk_arc.lock()
                {
                    disk.set_mounted(true);
                }
                if self.swcount_enabled && record.len() >= 6 {
                    let kind = u16::from_le_bytes([record[4], record[5]]);
                    let is_workload_exec = kind == 3
                        && !record
                            .get(pv::RECORD_HEADER..)
                            .is_some_and(|p| p.starts_with(b"/init\0"));
                    if kind == 10 || is_workload_exec {
                        let buf = self.swcount_buf.context(
                            "software branch counting is enabled, but swcount_buf was not published",
                        )?;
                        let mut flags_b = [0u8; 8];
                        self.ram_read(buf + pv::SWCOUNT_FLAGS, &mut flags_b)?;
                        if u64::from_le_bytes(flags_b) & pv::SWCOUNT_FLAG_INIT_READY == 0 {
                            bail!(
                                "software branch counting is enabled, but guest init did not \
                                 acknowledge falsim-swcount readiness before launching workload \
                                 (check initrd)"
                            );
                        }
                    }
                }
                if profile_stats::enabled() && record.len() >= 6 {
                    let kind = u16::from_le_bytes([record[4], record[5]]) as usize;
                    let idx = kind.min(profile_stats::EV_KINDS - 1);
                    profile_stats::add(&profile_stats::STATS.emit_by_kind[idx], 1);
                }
                // A switch joins the pending batch, which is written first
                // when it had no room for the switch.
                if falsim_trace::switches::is_switch(record) {
                    if obs.wants_trace_records()
                        && let Some(encoder) = self.switches.as_mut()
                        && let Some(batch) = encoder.add(self.step, record)?
                    {
                        obs.record(self.step, &batch);
                    }
                    return Ok(());
                }
                if !obs.wants_trace_records() && record.len() >= 6 {
                    let kind = u16::from_le_bytes([record[4], record[5]]);
                    // Unrecorded exploration only inspects marks (kind 10) and
                    // kernel console lines (kind 1).
                    if kind != 10 && kind != 1 {
                        return Ok(());
                    }
                }

                // Any other record is an event, which waits in the record
                // buffer for the clock of its step (write_event). Emitting
                // a record is all this step does, so nothing else is
                // written in between and nothing stops the machine.
                self.event_pending = true;
            }
            pv::PORT_NET_TX => {
                let addr = value;
                let mut len_b = [0u8; 4];
                self.ram.read_gpa(addr, &mut len_b)?;
                let len = u32::from_le_bytes(len_b) as usize;
                if (14..=pv::NET_FRAME_MAX).contains(&len) {
                    let mut frame = vec![0u8; len];
                    self.ram.read_gpa(addr + 4, &mut frame)?;
                    self.tx_pending = Some(frame);
                }
            }
            pv::PORT_BLK_REQ => {
                let req_gpa = value;
                let mut hdr = [0u8; pv::BLK_REQ_SIZE];
                self.ram.read_gpa(req_gpa, &mut hdr)?;
                let op = u32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
                let sector = u64::from_le_bytes([
                    hdr[8], hdr[9], hdr[10], hdr[11], hdr[12], hdr[13], hdr[14], hdr[15],
                ]);
                let buf_gpa = u64::from_le_bytes([
                    hdr[16], hdr[17], hdr[18], hdr[19], hdr[20], hdr[21], hdr[22], hdr[23],
                ]);
                let len = u32::from_le_bytes([hdr[24], hdr[25], hdr[26], hdr[27]]) as usize;

                let (status, delay_ns) = if let Some(disk_arc) = self.disk.clone() {
                    let mut disk = disk_arc
                        .lock()
                        .map_err(|_| anyhow::anyhow!("virtual disk lock poisoned"))?;
                    let base_us = match op {
                        pv::BLK_OP_FLUSH => disk.faults().flush_latency_us,
                        pv::BLK_OP_READ => disk.faults().read_latency_us,
                        pv::BLK_OP_WRITE | pv::BLK_OP_WRITE_FUA => disk.faults().write_latency_us,
                        _ => 0,
                    };
                    let delay_ns = disk.sample_io_delay_ns(base_us);
                    let is_write_or_flush = matches!(
                        op,
                        pv::BLK_OP_WRITE | pv::BLK_OP_WRITE_FUA | pv::BLK_OP_FLUSH
                    );
                    if disk.should_fail_io_op(is_write_or_flush) {
                        (pv::BLK_STATUS_IOERR, delay_ns)
                    } else {
                        let st = match op {
                            pv::BLK_OP_FLUSH => {
                                disk.flush()?;
                                pv::BLK_STATUS_OK
                            }
                            pv::BLK_OP_READ => {
                                if len == 0 || len > pv::BLK_IO_MAX {
                                    pv::BLK_STATUS_IOERR
                                } else {
                                    let mut buf = vec![0u8; len];
                                    if disk.read_sectors(sector, &mut buf)? {
                                        drop(disk);
                                        self.ram_write(buf_gpa, &buf)?;
                                        pv::BLK_STATUS_OK
                                    } else {
                                        pv::BLK_STATUS_IOERR
                                    }
                                }
                            }
                            pv::BLK_OP_WRITE | pv::BLK_OP_WRITE_FUA => {
                                if len == 0 || len > pv::BLK_IO_MAX {
                                    pv::BLK_STATUS_IOERR
                                } else {
                                    let mut buf = vec![0u8; len];
                                    self.ram.read_gpa(buf_gpa, &mut buf)?;
                                    let fua = op == pv::BLK_OP_WRITE_FUA;
                                    if disk.write_sectors(sector, &buf, fua)? {
                                        pv::BLK_STATUS_OK
                                    } else {
                                        pv::BLK_STATUS_IOERR
                                    }
                                }
                            }
                            _ => pv::BLK_STATUS_IOERR,
                        };
                        (st, delay_ns)
                    }
                } else {
                    (pv::BLK_STATUS_IOERR, 0)
                };
                if delay_ns > 0 {
                    self.clock.now = self.clock.now.saturating_add(delay_ns);
                }
                self.ram_write(req_gpa + 4, &status.to_le_bytes())?;
            }
            pv::PORT_TIMER => {
                let delta = value;
                let slack = if delta == 0 {
                    0
                } else {
                    self.timer_armed_at = Some(self.step);
                    self.schedule.slack_at(self.step)
                };
                self.clock.arm(delta + slack);
            }
            pv::PORT_IDLE => {
                if self.cluster_mode {
                    self.idle = true;
                    return Ok(());
                }
                // With a person typing, idle time passes in real time: wait
                // for input until the next timer is due, and only jump to
                // the timer when none came.
                let console_pending =
                    self.virtio_console_pending || self.fast_virtio_slot_pending(pv::VIRTIO_SLOT_CONSOLE);
                if let Some(input) = &mut self.input {
                    if !self.typed.is_empty() || self.input_sent || console_pending {
                        return Ok(());
                    }
                    let timeout = self.clock.deadline.map(|deadline| {
                        std::time::Duration::from_nanos(deadline.saturating_sub(self.clock.now))
                    });
                    let bytes = input.wait(timeout);
                    if !bytes.is_empty() {
                        self.typed.extend(bytes);
                        return Ok(());
                    }
                }
                // A pending request wakes the VM like a timer would.
                // With neither, the guest is idle for good unless an
                // interrupt is sent before it runs again (stall_if_idle).
                if !self.clock.idle() && !self.inspect && !console_pending {
                    self.idle = true;
                }
            }
            pv::PORT_EXIT => {
                self.stop = Some(Stop::Guest(GuestExit::from_port(value as u32)));
            }
            pv::PORT_SETUP => {
                let shared = value;
                pv::check_interface(self.guest_interface(shared)?)?;
                self.ram_write(shared + pv::SHARED_EPOCH, &self.epoch.to_le_bytes())?;
                if let Some(net) = self.net_config {
                    let mut ring_b = [0u8; 8];
                    let mut slots_b = [0u8; 4];
                    self.ram
                        .read_gpa(shared + pv::SHARED_NET_RX_RING, &mut ring_b)?;
                    self.ram
                        .read_gpa(shared + pv::SHARED_NET_RX_SLOTS, &mut slots_b)?;
                    let ring = u64::from_le_bytes(ring_b);
                    let slots = u32::from_le_bytes(slots_b);
                    if ring == 0 && slots == 0 {
                        // Standard virtio-net guest: no PV net_rx_ring.
                        self.net_rx_ring = None;
                    } else if ring == 0 || !(1..=pv::NET_RX_SLOTS_MAX).contains(&slots) {
                        bail!(
                            "guest advertised invalid net_rx_ring={ring:#x} slots={slots}"
                        );
                    } else {
                        self.ram_write(shared + pv::SHARED_NET_ENABLED, &1u32.to_le_bytes())?;
                        self.ram_write(shared + pv::SHARED_NET_MAC, &net.mac)?;
                        self.net_rx_ring = Some(ring);
                        self.net_rx_slots = slots;
                    }
                } else {
                    self.ram_write(shared + pv::SHARED_NET_ENABLED, &0u32.to_le_bytes())?;
                }
                if let Some(fb) = self.fb_region {
                    self.ram_write(shared + pv::SHARED_FB_ADDR, &fb.addr.to_le_bytes())?;
                    self.ram_write(shared + pv::SHARED_FB_WIDTH, &fb.width.to_le_bytes())?;
                    self.ram_write(shared + pv::SHARED_FB_HEIGHT, &fb.height.to_le_bytes())?;
                    self.ram_write(shared + pv::SHARED_FB_STRIDE, &fb.stride.to_le_bytes())?;
                    self.ram_write(shared + pv::SHARED_FB_SIZE, &fb.size.to_le_bytes())?;
                    self.ram_write(shared + pv::SHARED_FB_ENABLED, &1u32.to_le_bytes())?;
                } else {
                    self.ram_write(shared + pv::SHARED_FB_ENABLED, &0u32.to_le_bytes())?;
                }
                if !self.virtio_blk_enabled
                    && let Some(disk_arc) = self.disk.clone()
                {
                    let sectors = disk_arc
                        .lock()
                        .map_err(|_| anyhow::anyhow!("virtual disk lock poisoned"))?
                        .sectors();
                    self.ram_write(shared + pv::SHARED_BLK_SECTORS, &sectors.to_le_bytes())?;
                    self.ram_write(shared + pv::SHARED_BLK_ENABLED, &1u32.to_le_bytes())?;
                } else {
                    self.ram_write(shared + pv::SHARED_BLK_SECTORS, &0u64.to_le_bytes())?;
                    self.ram_write(shared + pv::SHARED_BLK_ENABLED, &0u32.to_le_bytes())?;
                }
                let (cov_addr, cov_size) = self.cov_region.map_or((0, 0), |c| (c.addr, c.size));
                self.ram_write(shared + pv::SHARED_COV_ADDR, &cov_addr.to_le_bytes())?;
                self.ram_write(shared + pv::SHARED_COV_SIZE, &cov_size.to_le_bytes())?;
                let guest_caps = self.guest_trace_flags(shared)?;
                let mut active_flags = 0u32;
                let mut clock_stride = 0u32;
                if self.fast_cluster_exits && self.cluster_mode && self.clock_is_exits {
                    if guest_caps & pv::TRACE_CAP_BUFFER_SWITCH != 0 {
                        clock_stride = pv::CLUSTER_EXITS_CLOCK_STRIDE;
                        active_flags |= pv::TRACE_FLAG_BUFFER_SWITCH;
                    }
                    if guest_caps & pv::TRACE_CAP_SHARED_TIMER != 0 {
                        active_flags |= pv::TRACE_FLAG_SHARED_TIMER;
                    }
                    if guest_caps & pv::TRACE_CAP_BUFFER_EVENTS != 0 {
                        active_flags |= pv::TRACE_FLAG_BUFFER_EVENTS;
                    }
                }
                if self.virtio_fast_path && (guest_caps & pv::TRACE_CAP_FAST_VIRTIO != 0) {
                    active_flags |= pv::TRACE_FLAG_FAST_VIRTIO;
                }
                #[cfg(target_arch = "aarch64")]
                if guest_caps & pv::TRACE_CAP_DEFERRED_IRQ != 0 {
                    active_flags |= pv::TRACE_FLAG_DEFERRED_IRQ;
                }
                if self.swcount_enabled {
                    let mut raw_buf = [0u8; 8];
                    self.ram_read(shared + pv::SHARED_SWCOUNT_BUF, &mut raw_buf)?;
                    let swc_buf = u64::from_le_bytes(raw_buf);
                    if swc_buf == 0 || (guest_caps & pv::TRACE_CAP_SWCOUNT) == 0 {
                        bail!(
                            "software branch counting is enabled, but this guest kernel does not \
                             expose /dev/falsim-swcount; rebuild the guest kernel or pass \
                             --swcount off"
                        );
                    }
                    self.ram_write(swc_buf + pv::SWCOUNT_TARGET, &u64::MAX.to_le_bytes())?;
                    self.ram_write(
                        swc_buf + pv::SWCOUNT_FLAGS,
                        &pv::SWCOUNT_FLAG_ACTIVE.to_le_bytes(),
                    )?;
                    self.swcount_buf = Some(swc_buf);
                    self.swcount_target_written = u64::MAX;
                    active_flags |= pv::TRACE_FLAG_SWCOUNT;
                }
                if self.sched_fuzz_ppm > 1_000_000 {
                    bail!(
                        "sched_fuzz_ppm ({}) must be in 0..=1_000_000",
                        self.sched_fuzz_ppm
                    );
                }
                if self.sched_fuzz_ppm > 0 {
                    if guest_caps & pv::TRACE_CAP_SCHED_FUZZ == 0 {
                        bail!(
                            "sched_fuzz_ppm ({}) is enabled, but this guest kernel does not \
                             advertise TRACE_CAP_SCHED_FUZZ; rebuild the guest kernel or pass \
                             --sched-fuzz-ppm 0",
                            self.sched_fuzz_ppm
                        );
                    }
                    self.ram_write(
                        shared + pv::SHARED_SCHED_FUZZ_SEED,
                        &self.sched_fuzz_seed.to_le_bytes(),
                    )?;
                    self.ram_write(
                        shared + pv::SHARED_SCHED_FUZZ_PPM,
                        &self.sched_fuzz_ppm.to_le_bytes(),
                    )?;
                    self.ram_write(
                        shared + pv::SHARED_SCHED_FUZZ_EVENTS,
                        &0u64.to_le_bytes(),
                    )?;
                    active_flags |= pv::TRACE_FLAG_SCHED_FUZZ;
                }
                self.deferred_irq = active_flags & pv::TRACE_FLAG_DEFERRED_IRQ != 0;
                self.fast_virtio = active_flags & pv::TRACE_FLAG_FAST_VIRTIO != 0;
                self.shared_timer = active_flags & pv::TRACE_FLAG_SHARED_TIMER != 0;
                self.sched_fuzz = active_flags & pv::TRACE_FLAG_SCHED_FUZZ != 0;
                if active_flags != 0 || guest_caps != 0 {
                    // Always write both knobs when the guest advertised any
                    // capability bits so unused capability bits are cleared
                    // without modifying reserved bytes on legacy v8 guests.
                    self.ram_write(shared + pv::SHARED_CLOCK_STRIDE, &clock_stride.to_le_bytes())?;
                    self.ram_write(shared + pv::SHARED_TRACE_FLAGS, &active_flags.to_le_bytes())?;
                }
                self.shared = Some(shared);
                self.io = Some(falsim_trace::io_records::Encoder::new());
                self.switches = Some(falsim_trace::switches::Encoder::new());
            }
            pv::PORT_COM1 => obs.serial(self.step, value as u8),
            _ => {}
        }
        Ok(())
    }

    /// Writes the event the guest emitted on this step, if it emitted
    /// one, stamped with the clock. The run calls this once the step has
    /// moved the clock, so the stamp is the clock as the step left it:
    /// what the guest computed since the step before is counted in the
    /// time of the event that ended it.
    pub(crate) fn write_event(&mut self, obs: &mut dyn Observer) {
        if !std::mem::take(&mut self.event_pending) {
            return;
        }
        falsim_trace::stamp_into(&self.record_buffer, self.clock.now, &mut self.event_buffer);
        obs.record(self.step, &self.event_buffer);
    }

    /// Writes the switches pending from an earlier window of steps as a
    /// batch at this step, ahead of anything else the step records.
    fn flush_switches(&mut self, obs: &mut dyn Observer) {
        // The clock is still as the step before left it, which is the time
        // of that step's switch.
        if let Some(encoder) = self.switches.as_mut() {
            for batch in encoder.at_step(self.step, self.clock.now) {
                obs.record(self.step, &batch);
            }
        }
    }

    /// Writes the switches still pending at the run's end as a batch at
    /// this step.
    pub(crate) fn finish_switches(&mut self, obs: &mut dyn Observer) {
        if let Some(encoder) = self.switches.as_mut() {
            for batch in encoder.finish(self.clock.now) {
                obs.record(self.step, &batch);
            }
        }
    }

    /// Ends the trace of a machine that stopped as `stop`, whichever way
    /// a machine stops. The trace holds what the inputs decide up to the
    /// last step, so a replay that pauses at that step and finishes its
    /// switches ([`Machine::finish_switches`]) makes the same trace.
    pub(crate) fn end_trace(&mut self, stop: Stop, obs: &mut dyn Observer) -> Result<()> {
        // A guest that stopped by itself did so at the same instruction in
        // every execution, so the trace takes what the guest buffered since
        // the last step. The time limit lands wherever the host's signal
        // finds the guest between two exits. How many records the guest
        // had buffered by then is the host's doing, so the trace leaves
        // them out.
        if !matches!(stop, Stop::TimedOut(_)) {
            self.drain_io(obs)?;
        }

        // Every pending switch was a step at or before the last one,
        // whatever stopped the machine.
        self.finish_switches(obs);
        Ok(())
    }

    /// Applies decoded `falsim_shared.trace_flags` bits to cached monitor flags.
    pub(crate) fn apply_negotiated_flags(&mut self, flags: u32) {
        self.deferred_irq = flags & pv::TRACE_FLAG_DEFERRED_IRQ != 0;
        self.fast_virtio = flags & pv::TRACE_FLAG_FAST_VIRTIO != 0;
        self.shared_timer = flags & pv::TRACE_FLAG_SHARED_TIMER != 0;
        self.sched_fuzz = flags & pv::TRACE_FLAG_SCHED_FUZZ != 0;
    }

    /// Updates `SHARED_SCHED_FUZZ_SEED` and `SHARED_SCHED_FUZZ_PPM` directly in
    /// guest RAM without dedicated fuzz or yield VM exits. Before `PORT_SETUP`
    /// (`shared` is `None`), stages the values so `PORT_SETUP` negotiates and
    /// writes them. After `PORT_SETUP`, no-ops when `ppm == 0` and
    /// `TRACE_FLAG_SCHED_FUZZ` was not negotiated, and fails closed if
    /// `ppm > 0` is requested on a guest that did not negotiate
    /// `TRACE_FLAG_SCHED_FUZZ` or if `ppm > 1_000_000`.
    pub(crate) fn set_sched_fuzz(&mut self, seed: u64, ppm: u32) -> Result<()> {
        if ppm > 1_000_000 {
            bail!("sched_fuzz_ppm ({ppm}) must be in 0..=1_000_000");
        }
        let eff_seed = if seed == 0 {
            0x9e37_79b9_7f4a_7c15
        } else {
            seed
        };
        let Some(shared) = self.shared else {
            self.sched_fuzz_ppm = ppm;
            self.sched_fuzz_seed = if ppm == 0 { 0 } else { eff_seed };
            return Ok(());
        };
        if !self.sched_fuzz {
            if ppm == 0 {
                return Ok(());
            }
            bail!(
                "sched_fuzz_ppm ({ppm}) requested on a guest that did not negotiate \
                 TRACE_FLAG_SCHED_FUZZ at boot"
            );
        }
        self.sched_fuzz_ppm = ppm;
        self.sched_fuzz_seed = eff_seed;
        self.ram_write(shared + pv::SHARED_SCHED_FUZZ_SEED, &eff_seed.to_le_bytes())?;
        self.ram_write(shared + pv::SHARED_SCHED_FUZZ_PPM, &ppm.to_le_bytes())?;
        Ok(())
    }

    /// Infallibly stages `(seed, ppm)` ONLY when the guest has not executed
    /// `PORT_SETUP` yet (`shared` is `None`). Caller must pre-validate
    /// `ppm <= 1_000_000`. After `PORT_SETUP`, leaves restored guest RAM
    /// untouched.
    pub(crate) fn set_sched_fuzz_pre_setup_infallible(&mut self, seed: u64, ppm: u32) {
        debug_assert!(ppm <= 1_000_000);
        if self.shared.is_none() {
            let eff_seed = if ppm == 0 {
                0
            } else if seed == 0 {
                0x9e37_79b9_7f4a_7c15
            } else {
                seed
            };
            self.sched_fuzz_ppm = ppm;
            self.sched_fuzz_seed = eff_seed;
        }
    }

    /// Reads cumulative guest scheduler perturbation count from
    /// `falsim_shared.sched_fuzz_events` (0 when inactive).
    pub(crate) fn sched_fuzz_events(&self) -> Result<u64> {
        if !self.sched_fuzz {
            return Ok(0);
        }
        let Some(shared) = self.shared else {
            return Ok(0);
        };
        let mut raw = [0u8; 8];
        self.ram_read(shared + pv::SHARED_SCHED_FUZZ_EVENTS, &mut raw)?;
        Ok(u64::from_le_bytes(raw))
    }

    /// Refreshes cached negotiated feature flags (`deferred_irq`, `fast_virtio`,
    /// `shared_timer`) from `falsim_shared.trace_flags` after snapshot restore.
    #[cfg(test)]
    pub(crate) fn refresh_negotiated_flags(&mut self) -> Result<()> {
        let flags = match self.shared {
            Some(shared) => self.guest_trace_flags(shared)?,
            None => 0,
        };
        self.apply_negotiated_flags(flags);
        Ok(())
    }

    /// Completes a delayed `virtio-blk` notification as a counted step:
    /// increments `step` first (so `timer_armed_at` and `schedule.slack_at`
    /// match normal counted exits), consumes any pending shared timer against
    /// the pre-delay clock, advances `clock.now` by `delay_ns`, and drains I/O.
    pub(crate) fn complete_delayed_block(
        &mut self,
        delay_ns: u64,
        obs: &mut dyn Observer,
    ) -> Result<()> {
        self.step += 1;
        self.sync_shared_timer()?;
        self.clock.now = self.clock.now.saturating_add(delay_ns);
        self.drain_io(obs)?;
        Ok(())
    }

    /// Consumes a pending shared-page timer update written by the guest when
    /// `TRACE_FLAG_SHARED_TIMER` is active, arming or disarming `self.clock`
    /// before any exit handler or deadline check runs.
    pub(crate) fn sync_shared_timer(&mut self) -> Result<()> {
        if !self.shared_timer {
            return Ok(());
        }
        let Some(shared) = self.shared else {
            return Ok(());
        };
        let mut dirty_b = [0u8; 4];
        self.ram_read(shared + pv::SHARED_TIMER_PENDING_DIRTY, &mut dirty_b)?;
        if u32::from_le_bytes(dirty_b) == 0 {
            return Ok(());
        }
        let mut delta_b = [0u8; 8];
        self.ram_read(shared + pv::SHARED_TIMER_PENDING_DELTA, &mut delta_b)?;
        self.ram_write(shared + pv::SHARED_TIMER_PENDING_DIRTY, &0u32.to_le_bytes())?;
        let delta = u64::from_le_bytes(delta_b);
        let slack = if delta == 0 {
            0
        } else {
            self.timer_armed_at = Some(self.step);
            self.schedule.slack_at(self.step)
        };
        self.clock.arm(delta.saturating_add(slack));
        Ok(())
    }

    /// Writes `status` into `falsim_shared.virtio_isr[slot]` and sets bit
    /// `slot` in `falsim_shared.virtio_isr_mask`. Returns `Ok(true)` when
    /// written (shared page exists and `slot < VIRTIO_MAX_SLOTS`).
    pub(crate) fn publish_fast_virtio_isr(&mut self, slot: u32, status: u32) -> Result<bool> {
        let Some(shared) = self.shared else {
            return Ok(false);
        };
        if status == 0 || (slot as usize) >= pv::VIRTIO_MAX_SLOTS {
            return Ok(false);
        }
        let slot_at = shared + pv::SHARED_VIRTIO_ISR + u64::from(slot) * 4;
        let mut cur_b = [0u8; 4];
        self.ram_read(slot_at, &mut cur_b)?;
        let next = u32::from_le_bytes(cur_b) | status;
        self.ram_write(slot_at, &next.to_le_bytes())?;

        let mask_at = shared + pv::SHARED_VIRTIO_ISR_MASK;
        let mut mask_b = [0u8; 4];
        self.ram_read(mask_at, &mut mask_b)?;
        let next_mask = u32::from_le_bytes(mask_b) | (1u32 << slot);
        self.ram_write(mask_at, &next_mask.to_le_bytes())?;
        Ok(true)
    }

    /// Returns true if `fast_virtio` is active and `virtio_isr[slot]` is non-zero.
    fn fast_virtio_slot_pending(&self, slot: u32) -> bool {
        if !self.fast_virtio || (slot as usize) >= pv::VIRTIO_MAX_SLOTS {
            return false;
        }
        let Some(shared) = self.shared else {
            return false;
        };
        let mut b = [0u8; 4];
        self.ram_read(shared + pv::SHARED_VIRTIO_ISR + u64::from(slot) * 4, &mut b)
            .is_ok()
            && u32::from_le_bytes(b) != 0
    }

    /// Takes the read and write records the guest buffered since the step
    /// before, with how many it had no room for, into the trace at this
    /// step, and sets both back to 0 for the guest to go on from, after
    /// the switches an earlier window left pending. Nothing for a guest
    /// kernel that buffers none.
    pub(crate) fn drain_io(&mut self, obs: &mut dyn Observer) -> Result<()> {
        let prof = profile_stats::enabled();
        let t0 = prof.then(std::time::Instant::now);
        if prof {
            profile_stats::add(&profile_stats::STATS.drain_io_calls, 1);
        }
        self.sync_shared_timer()?;
        let wants_trace = obs.wants_trace_records();
        if wants_trace {
            self.flush_switches(obs);
        }
        let Some(shared) = self.shared else {
            if let Some(t) = t0 {
                profile_stats::add(
                    &profile_stats::STATS.drain_io_ns,
                    t.elapsed().as_nanos() as u64,
                );
            }
            return Ok(());
        };
        if wants_trace && self.io.is_none() {
            if let Some(t) = t0 {
                profile_stats::add(
                    &profile_stats::STATS.drain_io_ns,
                    t.elapsed().as_nanos() as u64,
                );
            }
            return Ok(());
        }
        let read_u32 = |ram: &Mapping, at: u64| -> Result<u32> {
            let mut bytes = [0u8; 4];
            ram.read_gpa(at, &mut bytes)?;
            Ok(u32::from_le_bytes(bytes))
        };
        let head = read_u32(&self.ram, shared + pv::SHARED_IO_HEAD)?;
        let lost = read_u32(&self.ram, shared + pv::SHARED_IO_LOST)?;
        if head == 0 && lost == 0 {
            if let Some(t) = t0 {
                profile_stats::add(
                    &profile_stats::STATS.drain_io_ns,
                    t.elapsed().as_nanos() as u64,
                );
            }
            return Ok(());
        }
        if prof {
            profile_stats::add(&profile_stats::STATS.drain_io_nonempty, 1);
        }
        if !wants_trace {
            self.ram
                .write_gpa(shared + pv::SHARED_IO_HEAD, &0u32.to_le_bytes())?;
            self.ram
                .write_gpa(shared + pv::SHARED_IO_LOST, &0u32.to_le_bytes())?;
            if let Some(t) = t0 {
                profile_stats::add(
                    &profile_stats::STATS.drain_io_ns,
                    t.elapsed().as_nanos() as u64,
                );
            }
            return Ok(());
        }
        let encoder = self.io.as_mut().expect("checked above");

        // The buffer, up to its fill, which the guest never sets past its
        // size.
        let size = read_u32(&self.ram, shared + pv::SHARED_IO_SIZE)?;
        let mut at = [0u8; 8];
        self.ram.read_gpa(shared + pv::SHARED_IO_BUF, &mut at)?;
        let len = head.min(size) as usize;
        let mut buffered = vec![0u8; len.min(pv::IO_BUF_MAX)];
        self.ram.read_gpa(u64::from_le_bytes(at), &mut buffered)?;
        self.ram
            .write_gpa(shared + pv::SHARED_IO_HEAD, &0u32.to_le_bytes())?;
        self.ram
            .write_gpa(shared + pv::SHARED_IO_LOST, &0u32.to_le_bytes())?;

        let mut sched = Vec::new();
        let mut events = Vec::new();
        for record in
            encoder.encode_with_sched_and_events(self.step, &buffered, lost, &mut sched, &mut events)
        {
            obs.record(self.step, &record);
        }
        for event in events {
            obs.record(self.step, &event);
        }

        // The wakes and buffered switches join the switches' pending batch in
        // chronological order, flushing first when a batch has no room.
        if let Some(switches) = self.switches.as_mut() {
            for ev in sched {
                let batch = match ev {
                    falsim_trace::io_records::SchedEvent::Wake(mut wake) => {
                        wake.ns = self.clock.now;
                        switches.add_wake(&wake)
                    }
                    falsim_trace::io_records::SchedEvent::Switch(sw) => {
                        switches.add_buffered_switch(&sw)
                    }
                };
                if let Some(batch) = batch {
                    obs.record(self.step, &batch);
                }
            }
        }
        if let Some(t) = t0 {
            profile_stats::add(
                &profile_stats::STATS.drain_io_ns,
                t.elapsed().as_nanos() as u64,
            );
        }
        Ok(())
    }

    /// The interface the guest kernel named in its shared page at
    /// `shared`.
    pub(crate) fn guest_interface(&self, shared: u64) -> Result<u32> {
        let mut version = [0u8; 4];
        self.ram_read(shared + pv::SHARED_INTERFACE, &mut version)?;
        Ok(u32::from_le_bytes(version))
    }

    /// Reads `falsim_shared.trace_flags` from guest RAM (0 on older kernels or
    /// when trace exit reduction was not enabled at `PORT_SETUP`).
    pub(crate) fn guest_trace_flags(&self, shared: u64) -> Result<u32> {
        let mut flags = [0u8; 4];
        self.ram_read(shared + pv::SHARED_TRACE_FLAGS, &mut flags)?;
        Ok(u32::from_le_bytes(flags))
    }

    #[cfg_attr(target_arch = "aarch64", allow(dead_code, reason = "used by x86 KVM port exits and unit tests"))]
    fn io_in(&mut self, port: u16, data: &mut [u8]) -> Result<()> {
        match port {
            pv::PORT_CLOCK => {
                let shared = self.shared.context("the VM read the clock before setup")?;
                let now = self.clock.now;
                self.ram_write(shared + pv::SHARED_NOW, &now.to_le_bytes())?;

                // A string read (`rep insl`) asks for several reads in one
                // exit, and each gets the clock's low 32 bits.
                let bytes = (now as u32).to_le_bytes();
                for (i, b) in data.iter_mut().enumerate() {
                    *b = bytes[i % bytes.len()];
                }
            }
            pv::PORT_COM1_LSR => data.fill(pv::LSR_IDLE),
            _ => data.fill(0xff),
        }
        Ok(())
    }
}

/// An inspection request as the shared page holds it: each of `args` and
/// a NUL. Refused when the guest kernel would not pass all of it on: more
/// bytes than it reads, or more arguments than it hands init, the rest of
/// which it drops without a word.
pub(crate) fn encode_request(args: &[String]) -> Result<Vec<u8>> {
    if args.len() > pv::REQUEST_ARGS_MAX {
        bail!(
            "the inspection request has {} arguments; the guest kernel passes on {}",
            args.len(),
            pv::REQUEST_ARGS_MAX
        );
    }
    let mut request = Vec::new();
    for arg in args {
        if arg.contains('\0') {
            bail!("an inspection argument contains NUL: {arg:?}");
        }
        request.extend_from_slice(arg.as_bytes());
        request.push(0);
    }
    if request.len() > pv::REQUEST_MAX {
        bail!(
            "the inspection request is {} bytes; the most is {}",
            request.len(),
            pv::REQUEST_MAX
        );
    }
    Ok(request)
}

/// A port write's value, zero-extended from however many bytes it wrote.
#[cfg_attr(target_arch = "aarch64", allow(dead_code, reason = "used by x86 KVM port exits and unit tests"))]
fn port_value(data: &[u8]) -> u32 {
    let mut bytes = [0u8; 4];
    bytes[..data.len().min(4)].copy_from_slice(&data[..data.len().min(4)]);
    u32::from_le_bytes(bytes)
}

#[cfg(test)]
mod tests {
    // Port reads the guest makes, answered by a machine's devices built
    // without KVM: one page of RAM holding the shared page at 0.
    use super::*;

    const QUANTUM: u64 = 5000;
    const PAGE: usize = 4096;

    #[test]
    fn repeated_switch_exits_do_not_allocate() {
        // Warm the encoder and guest buffer, then emit the same task without a batch flush.
        const SWITCH_KIND: u16 = 14;
        const TASK_PID: u32 = 40;
        const TASK_TID: u32 = 41;
        const TASK_NAME: &[u8] = b"worker\0";
        const WARM_STEPS: u64 = 32;
        const MEASURED_STEPS: u64 = 8;
        let mut dev = devices(0);
        dev.switches = Some(falsim_trace::switches::Encoder::new());
        let mut record = Vec::new();
        // The header, the system call the task before blocked in (none),
        // then the task's name.
        const NO_SYSCALL: i32 = -1;
        record.extend_from_slice(&((pv::RECORD_HEADER + 4 + TASK_NAME.len()) as u32).to_le_bytes());
        record.extend_from_slice(&SWITCH_KIND.to_le_bytes());
        record.extend_from_slice(&0u16.to_le_bytes());
        record.extend_from_slice(&TASK_PID.to_le_bytes());
        record.extend_from_slice(&TASK_TID.to_le_bytes());
        record.extend_from_slice(&0u32.to_le_bytes());
        record.extend_from_slice(&NO_SYSCALL.to_le_bytes());
        record.extend_from_slice(TASK_NAME);
        dev.ram.write(IO_BUF, &record).unwrap();
        let pointer = (IO_BUF_GPA as u32).to_le_bytes();
        let mut kept = Kept::default();
        for step in 1..=WARM_STEPS {
            dev.step = step;
            dev.io_out(pv::PORT_EMIT, &pointer, &mut kept).unwrap();
        }

        let allocations = test_alloc::count(|| {
            for step in WARM_STEPS + 1..=WARM_STEPS + MEASURED_STEPS {
                dev.step = step;
                dev.io_out(pv::PORT_EMIT, &pointer, &mut kept).unwrap();
            }
        });
        assert_eq!(allocations, 0);
        assert!(kept.0.is_empty());
    }

    #[test]
    fn push_hid_events_wraps_ring_and_rejects_overflow() {
        let mut dev = devices(0);
        let shared = dev.shared.expect("test devices have a shared page");

        // Advance prod/cons near the end of the 32-slot ring so our push wraps around slot 0.
        let start = pv::HID_SLOTS - 2;
        dev.ram_write(shared + pv::SHARED_HID_PROD, &start.to_le_bytes())
            .unwrap();
        dev.ram_write(shared + pv::SHARED_HID_CONS, &start.to_le_bytes())
            .unwrap();

        let batch = [
            net::HidEvent {
                kind: 3,
                code: 0,
                value: 16384,
            },
            net::HidEvent {
                kind: 3,
                code: 1,
                value: 8192,
            },
            net::HidEvent {
                kind: 1,
                code: 0x110,
                value: 1,
            },
            net::HidEvent {
                kind: 0,
                code: 0,
                value: 0,
            },
        ];
        assert_eq!(dev.push_hid_events(&batch).unwrap(), shared);

        let mut prod_b = [0u8; 4];
        dev.ram_read(shared + pv::SHARED_HID_PROD, &mut prod_b)
            .unwrap();
        assert_eq!(u32::from_le_bytes(prod_b), start + 4);

        // Verify wrapped slots (30, 31, 0, 1) match the pushed events byte-for-byte.
        for (i, ev) in batch.iter().enumerate() {
            let slot = ((start + i as u32) % pv::HID_SLOTS) as u64;
            let mut raw = [0u8; 8];
            dev.ram_read(shared + pv::SHARED_HID_RING + slot * pv::HID_EVENT_SIZE, &mut raw)
                .unwrap();
            assert_eq!(u16::from_le_bytes([raw[0], raw[1]]), ev.kind);
            assert_eq!(u16::from_le_bytes([raw[2], raw[3]]), ev.code);
            assert_eq!(i32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]), ev.value);
        }

        // Pushing 29 more events when 4/32 are already unread must fail cleanly.
        let overflow = vec![
            net::HidEvent {
                kind: 0,
                code: 0,
                value: 0,
            };
            (pv::HID_SLOTS - 3) as usize
        ];
        let err = dev.push_hid_events(&overflow).unwrap_err();
        assert!(err.to_string().contains("HID ring is full"), "{err:#}");
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn the_extras_slot_is_reserved_only_where_the_host_reaches_it() {
        // Address widths on both sides of the slot's 39 bits: 36 is an Ivy
        // Bridge's. A narrow host records the host model without the slot
        // and refuses both fixed models, which show the guest 39 bits.
        assert_eq!(EXTRAS_ADDRESS_BITS, 39);
        assert_eq!(extras_for_bits(CpuModel::V3, 39).unwrap(), Extras::Reserved);
        assert_eq!(
            extras_for_bits(CpuModel::V3Compat, 39).unwrap(),
            Extras::Reserved
        );
        assert!(extras_for_bits(CpuModel::V3Compat, 36).is_err());
        assert_eq!(
            extras_for_bits(CpuModel::Host, 48).unwrap(),
            Extras::Reserved
        );
        assert_eq!(extras_for_bits(CpuModel::Host, 36).unwrap(), Extras::Absent);
        let refused = extras_for_bits(CpuModel::V3, 36).unwrap_err().to_string();
        assert!(
            refused.contains("36") && refused.contains("--cpu host"),
            "{refused}"
        );
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn a_recorded_slot_past_the_host_says_where_it_replays() {
        // A recorded run that reserves the extras slot, rebuilt on hosts on
        // both sides of the slot's 39 bits: the narrower one refuses, says
        // to replay where the bits are, and offers recording again only as
        // a different run.
        recorded_slot_fits(EXTRAS_ADDRESS_BITS).unwrap();
        let refused = recorded_slot_fits(36).unwrap_err().to_string();
        assert_eq!(
            refused,
            "this run reserves the extras slot, which needs 39 physical address bits, and this \
             CPU reaches 36; replay it on a host whose CPU reaches 39. Recording it again here \
             with --cpu host makes a different run, without the slot"
        );
    }

    /// The devices of a machine that has set up its shared page at RAM_BASE,
    /// with a page after it for the guest's record buffer.
    fn devices(now: u64) -> Devices {
        let mut clock = Clock::new(QUANTUM);
        clock.now = now;
        Devices {
            ram: Mapping::anonymous(2 * PAGE).unwrap(),
            clock,
            schedule: Schedule::default(),
            shared: Some(RAM_BASE),
            epoch: 0,
            step: 0,
            stop: None,
            inspect: false,
            idle: false,
            input: None,
            typed: std::collections::VecDeque::new(),
            input_sent: false,
            virtio_console_pending: false,
            timer_armed_at: None,
            io: Some(falsim_trace::io_records::Encoder::new()),
            switches: None,
            record_buffer: Vec::new(),
            event_pending: false,
            event_buffer: Vec::new(),
            net_config: None,
            fb_region: None,
            cov_region: None,
            disk: None,
            net_rx_ring: None,
            net_rx_slots: 0,
            tx_queue: std::collections::VecDeque::new(),
            tx_pending: None,
            cluster_mode: false,
            net_rx_pending: false,
            dirty_log_enabled: false,
            monitor_dirty_pages: std::collections::BTreeSet::new(),
            keyframe_dirty_pages: checkpoint::PageBitmap::default(),
            virtio_blk_enabled: false,
            clock_is_exits: false,
            fast_cluster_exits: false,
            virtio_fast_path: false,
            deferred_irq: false,
            fast_virtio: false,
            shared_timer: false,
            sched_fuzz_ppm: 0,
            sched_fuzz_seed: 0,
            sched_fuzz: false,
            virtio_irq_pending: false,
            swcount_enabled: false,
            swcount_buf: None,
            swcount_target_written: 0,
            poisoned: None,
        }
    }

    /// Where the tests' guest keeps its record buffer, and how big it is.
    const IO_BUF: u64 = PAGE as u64;
    const IO_BUF_GPA: u64 = RAM_BASE + IO_BUF;
    const IO_SIZE: u32 = PAGE as u32;

    /// Lays `buffered` into the record buffer as the guest would, with
    /// `lost` records it had no room for.
    fn buffer(dev: &mut Devices, buffered: &[u8], lost: u32) {
        dev.ram.write(IO_BUF, buffered).unwrap();
        dev.ram
            .write(pv::SHARED_IO_BUF, &IO_BUF_GPA.to_le_bytes())
            .unwrap();
        dev.ram
            .write(pv::SHARED_IO_SIZE, &IO_SIZE.to_le_bytes())
            .unwrap();
        dev.ram
            .write(pv::SHARED_IO_HEAD, &(buffered.len() as u32).to_le_bytes())
            .unwrap();
        dev.ram
            .write(pv::SHARED_IO_LOST, &lost.to_le_bytes())
            .unwrap();
    }

    /// A u32 field of the shared page.
    fn shared_u32(dev: &Devices, at: u64) -> u32 {
        let mut bytes = [0u8; 4];
        dev.ram.read(at, &mut bytes).unwrap();
        u32::from_le_bytes(bytes)
    }

    /// One write record as the guest lays it out.
    fn guest_write(tid: u32, pos: u64, count: u32) -> Vec<u8> {
        let mut r = Vec::new();
        let len = falsim_trace::io_records::GUEST_HEADER_LEN + 12;
        r.extend_from_slice(&(len as u16).to_le_bytes());
        r.extend_from_slice(&[1, 0]);
        r.extend_from_slice(&tid.to_le_bytes());
        r.extend_from_slice(&7u64.to_le_bytes());
        r.extend_from_slice(&1u32.to_le_bytes());
        r.extend_from_slice(&pos.to_le_bytes());
        r.extend_from_slice(&count.to_le_bytes());
        r
    }

    /// Keeps every record it is given, with its step.
    #[derive(Default)]
    struct Kept(Vec<(u64, Vec<u8>)>);
    impl Observer for Kept {
        fn record(&mut self, step: u64, record: &[u8]) {
            self.0.push((step, record.to_vec()));
        }
    }

    /// A mark record as the guest lays one out, from init.
    fn guest_mark(text: &[u8]) -> Vec<u8> {
        const MARK_KIND: u16 = 10;
        const INIT: u32 = 1;
        let mut r = Vec::new();
        r.extend_from_slice(&((pv::RECORD_HEADER + text.len()) as u32).to_le_bytes());
        r.extend_from_slice(&MARK_KIND.to_le_bytes());
        r.extend_from_slice(&0u16.to_le_bytes());
        r.extend_from_slice(&INIT.to_le_bytes());
        r.extend_from_slice(&INIT.to_le_bytes());
        r.extend_from_slice(&0u32.to_le_bytes());
        r.extend_from_slice(text);
        r
    }

    #[test]
    fn an_event_goes_into_the_trace_with_the_clock_its_step_leaves() {
        // Tests that an event's record is stamped with the clock after
        // the event's step, which counts what the guest computed up to
        // the event, and not with the clock the step began at. The guest
        // emits a mark at step 7 with the clock at 1,000: nothing is
        // recorded yet. The step then moves the clock to 6,000, as the
        // guest's branches since the step before do, and the event is
        // written: one record at step 7, a mark at 6,000. Writing again
        // writes nothing.
        const STEP: u64 = 7;
        const BEGAN_AT: u64 = 1_000;
        const LEFT_AT: u64 = 6_000;
        let mut dev = devices(BEGAN_AT);
        dev.step = STEP;
        dev.ram.write(IO_BUF, &guest_mark(b"hello")).unwrap();
        let pointer = (IO_BUF_GPA as u32).to_le_bytes();
        let mut kept = Kept::default();
        dev.io_out(pv::PORT_EMIT, &pointer, &mut kept).unwrap();
        assert!(kept.0.is_empty());

        dev.clock.now = LEFT_AT;
        dev.write_event(&mut kept);
        dev.write_event(&mut kept);
        assert_eq!(kept.0.len(), 1);
        let (step, record) = &kept.0[0];
        let event = falsim_trace::Event::decode(*step, record).unwrap();
        assert_eq!((event.step, event.ns), (STEP, LEFT_AT));
        assert_eq!(
            event.kind,
            falsim_trace::EventKind::Mark {
                text: "hello".into()
            }
        );
    }

    #[test]
    fn buffered_records_go_into_the_trace_at_the_step() {
        // Two writes and two lost records in the guest's buffer at step
        // 12: the trace gets them at step 12, and the buffer and the lost
        // count are back at 0 for the guest to go on from.
        let mut dev = devices(0);
        dev.step = 12;
        let buffered = [guest_write(3, 0, 10), guest_write(3, 10, 5)].concat();
        buffer(&mut dev, &buffered, 2);
        let mut kept = Kept::default();
        dev.drain_io(&mut kept).unwrap();

        assert!(kept.0.iter().all(|(step, _)| *step == 12));
        let log = falsim_trace::io_records::decode(&kept.0).unwrap();
        assert_eq!(log.records.len(), 3);
        assert_eq!(log.lost(), 2);
        assert_eq!(shared_u32(&dev, pv::SHARED_IO_HEAD), 0);
        assert_eq!(shared_u32(&dev, pv::SHARED_IO_LOST), 0);
    }

    /// A time limit that stopped a guest computing in user space.
    fn timed_out() -> Stop {
        Stop::TimedOut(Stall {
            rip: 0,
            mode: CpuMode::User,
            since_exit: std::time::Duration::ZERO,
        })
    }

    #[test]
    fn a_time_limit_leaves_buffered_records_out_of_the_trace() {
        // A write the guest buffered after its last exit, and a machine
        // that stops at its time limit: the trace gets nothing, as a replay
        // paused at the last step makes nothing, and the guest's buffer
        // stays as the guest left it. The same buffer under a triple
        // fault, which the guest reaches by itself, goes into the trace.
        let mut dev = devices(0);
        dev.step = 12;
        buffer(&mut dev, &guest_write(3, 0, 10), 0);
        let mut kept = Kept::default();
        dev.end_trace(timed_out(), &mut kept).unwrap();
        assert!(kept.0.is_empty());
        assert_ne!(shared_u32(&dev, pv::SHARED_IO_HEAD), 0);

        dev.end_trace(Stop::TripleFault, &mut kept).unwrap();
        let log = falsim_trace::io_records::decode(&kept.0).unwrap();
        assert_eq!(log.records.len(), 1);
        assert!(kept.0.iter().all(|(step, _)| *step == 12));
    }

    /// A switch record as the guest lays one out, to the thread `tid`.
    fn guest_switch(tid: u32) -> Vec<u8> {
        const SWITCH_KIND: u16 = 14;
        const TASK_PID: u32 = 40;
        const TASK_NAME: &[u8] = b"worker\0";
        let mut r = Vec::new();
        // The header, the system call the task before blocked in (none),
        // then the task's name.
        const NO_SYSCALL: i32 = -1;
        r.extend_from_slice(&((pv::RECORD_HEADER + 4 + TASK_NAME.len()) as u32).to_le_bytes());
        r.extend_from_slice(&SWITCH_KIND.to_le_bytes());
        r.extend_from_slice(&0u16.to_le_bytes());
        r.extend_from_slice(&TASK_PID.to_le_bytes());
        r.extend_from_slice(&tid.to_le_bytes());
        r.extend_from_slice(&0u32.to_le_bytes());
        r.extend_from_slice(&NO_SYSCALL.to_le_bytes());
        r.extend_from_slice(TASK_NAME);
        r
    }

    /// Devices whose guest switched to a thread at each of `steps`, with
    /// the switches still pending and the machine at the last of them.
    fn devices_with_pending_switches(steps: &[u64]) -> Devices {
        let mut dev = devices(0);
        dev.switches = Some(falsim_trace::switches::Encoder::new());
        let pointer = (IO_BUF_GPA as u32).to_le_bytes();
        let mut kept = Kept::default();
        for (i, step) in steps.iter().enumerate() {
            dev.step = *step;
            dev.ram.write(IO_BUF, &guest_switch(i as u32)).unwrap();
            dev.io_out(pv::PORT_EMIT, &pointer, &mut kept).unwrap();
        }
        assert!(kept.0.is_empty());
        dev
    }

    /// The steps of the switches in the batches among `records`.
    fn switch_steps(records: &[(u64, Vec<u8>)]) -> Vec<u64> {
        let mut decoder = falsim_trace::switches::Decoder::default();
        let mut switches = Vec::new();
        for (step, record) in records {
            assert!(falsim_trace::switches::is_batch(record));
            decoder
                .decode(*step, record, &mut switches, &mut Vec::new())
                .unwrap();
        }
        switches.iter().map(|s| s.step).collect()
    }

    #[test]
    fn every_stop_writes_the_pending_switches() {
        // Switches at steps 3 and 5 still pending, and a machine that
        // stops at step 6 each way a machine stops: a guest exit, a stall
        // at the idle port, a triple fault and the time limit. Each trace
        // ends with one batch at step 6 holding both switches.
        const SWITCHED_AT: [u64; 2] = [3, 5];
        const STOPPED_AT: u64 = 6;
        let exit_port = |port: u16| {
            let mut dev = devices_with_pending_switches(&SWITCHED_AT);
            dev.step = STOPPED_AT;
            let mut kept = Kept::default();
            dev.io_out(port, &0u32.to_le_bytes(), &mut kept).unwrap();
            (dev, kept)
        };
        let (exited, kept_exit) = exit_port(pv::PORT_EXIT);
        let (mut stalled, mut kept_stall) = exit_port(pv::PORT_IDLE);
        assert_eq!(stalled.stop, None);
        assert_eq!(
            stalled.stall_if_idle(&mut kept_stall).unwrap(),
            Some(Stop::Stalled)
        );
        assert_eq!(stalled.stop, Some(Stop::Stalled));
        let mut faulted = devices_with_pending_switches(&SWITCHED_AT);
        faulted.step = STOPPED_AT;
        faulted.stop = Some(Stop::TripleFault);
        let mut limited = devices_with_pending_switches(&SWITCHED_AT);
        limited.step = STOPPED_AT;
        limited.stop = Some(timed_out());

        for (mut dev, mut kept) in [
            (exited, kept_exit),
            (stalled, kept_stall),
            (faulted, Kept::default()),
            (limited, Kept::default()),
        ] {
            let stop = dev.stop.unwrap();
            dev.end_trace(stop, &mut kept).unwrap();
            assert_eq!(kept.0.len(), 1, "{stop:?}");
            assert_eq!(kept.0[0].0, STOPPED_AT, "{stop:?}");
            assert_eq!(switch_steps(&kept.0), SWITCHED_AT, "{stop:?}");
        }
    }

    #[test]
    fn an_idle_exit_stalls_only_when_nothing_wakes_the_guest() {
        // An idle exit with no timer armed and no request pending does
        // not stop the machine at the exit: the verdict waits for the
        // guest's next entry, where a request sent in between, one the
        // APIC took (which clears `idle`) or one still waiting for it,
        // lets the guest run on, and nothing sent stalls the machine and
        // ends its trace at the exit's step.
        let idle_exit = || {
            let mut dev = devices(0);
            dev.step = 6;
            dev.io_out(pv::PORT_IDLE, &0u32.to_le_bytes(), &mut Kept::default())
                .unwrap();
            assert!(dev.idle);
            assert_eq!(dev.stop, None);
            dev
        };

        let mut woken = idle_exit();
        woken.idle = false;
        assert_eq!(woken.stall_if_idle(&mut Kept::default()).unwrap(), None);
        assert_eq!(woken.stop, None);

        let mut asked = idle_exit();
        asked.inspect = true;
        assert_eq!(asked.stall_if_idle(&mut Kept::default()).unwrap(), None);
        assert_eq!(asked.stop, None);

        let mut alone = idle_exit();
        let mut kept = Kept::default();
        assert_eq!(alone.stall_if_idle(&mut kept).unwrap(), Some(Stop::Stalled));
        assert_eq!(alone.stop, Some(Stop::Stalled));
        assert!(!alone.idle);

        // A timer armed wakes the guest at the exit itself.
        let mut timed = devices(0);
        timed.clock.arm(1000);
        timed
            .io_out(pv::PORT_IDLE, &0u32.to_le_bytes(), &mut Kept::default())
            .unwrap();
        assert!(!timed.idle);

        // An unacknowledged virtio-console interrupt prevents PORT_IDLE from
        // blocking in Input::wait() or stalling the VM before the guest handles it.
        struct PanicInput;
        impl Input for PanicInput {
            fn wait(&mut self, _timeout: Option<std::time::Duration>) -> Vec<u8> {
                panic!("PORT_IDLE must not wait for more input while virtio-console IRQ is pending")
            }
        }
        let mut con_irq = devices(0);
        con_irq.input = Some(Box::new(PanicInput));
        con_irq.virtio_console_pending = true;
        con_irq
            .io_out(pv::PORT_IDLE, &0u32.to_le_bytes(), &mut Kept::default())
            .unwrap();
        assert!(!con_irq.idle);
        assert_eq!(con_irq.stall_if_idle(&mut Kept::default()).unwrap(), None);
    }

    #[test]
    fn a_trace_is_ended_once() {
        // A replay ends its trace where the recording's time limit fell,
        // and a machine that stopped has ended its own: ending a trace
        // again writes no second batch.
        let mut dev = devices_with_pending_switches(&[3]);
        let mut kept = Kept::default();
        dev.finish_switches(&mut kept);
        dev.end_trace(Stop::Stalled, &mut kept).unwrap();
        dev.finish_switches(&mut kept);
        assert_eq!(kept.0.len(), 1);
    }

    #[test]
    fn a_step_with_nothing_buffered_adds_nothing() {
        // An empty buffer with nothing lost: no trace record.
        let mut dev = devices(0);
        buffer(&mut dev, &[], 0);
        let mut kept = Kept::default();
        dev.drain_io(&mut kept).unwrap();
        assert!(kept.0.is_empty());
    }

    #[test]
    fn framebuffer_layout_reserves_top_of_ram_and_enforces_limit() {
        let (info, off, alloc) =
            framebuffer_layout(0x4000_0000, 256 << 20, FramebufferConfig::default()).unwrap();
        assert_eq!(info.width, 1280);
        assert_eq!(info.height, 720);
        assert_eq!(info.stride, 1280 * 4);
        assert_eq!(info.size, 1280 * 720 * 4);
        assert_eq!(alloc, 4 << 20);
        assert_eq!(off, (256 - 4) << 20);
        assert_eq!(info.addr, 0x4000_0000 + off);

        let err = framebuffer_layout(
            0x4000_0000,
            256 << 20,
            FramebufferConfig {
                width: 1920,
                height: 1080,
            },
        )
        .unwrap_err();
        assert!(err.to_string().contains("exceeds"), "{err}");
    }

    /// The coverage region goes right below the framebuffer, or at the top
    /// of RAM without one, and the kernel's RAM ends below it.
    #[test]
    fn the_coverage_region_goes_below_the_framebuffer() {
        let base = 0x4000_0000;
        let with_fb = top_of_ram(
            base,
            256 << 20,
            Some(FramebufferConfig::default()),
            true,
            true,
        )
        .unwrap();
        let fb_off = (256 - 4) << 20;
        assert_eq!(with_fb.fb.map(|(_, off, _)| off), Some(fb_off));
        let cov_off = fb_off - coverage::REGION_SIZE;
        assert_eq!(
            with_fb.coverage,
            Some((
                coverage::CoverageInfo {
                    addr: base + cov_off,
                    size: coverage::REGION_SIZE as u32
                },
                cov_off
            ))
        );
        assert_eq!(with_fb.usable_end, cov_off);

        // With a 64 KiB-aligned (non-2 MiB-aligned) top of RAM, legacy
        // (`virtio_devices: false`) keeps 64 KiB alignment while VirtIO
        // aligns down to 2 MiB for DAX.
        let unaligned_top = (256 << 20) - (64 << 10);
        let legacy = top_of_ram(base, unaligned_top, None, true, false).unwrap();
        let virtio = top_of_ram(base, unaligned_top, None, true, true).unwrap();
        let legacy_off = legacy.coverage.unwrap().1;
        let virtio_off = virtio.coverage.unwrap().1;
        assert_eq!(legacy_off % (64 << 10), 0);
        assert_ne!(legacy_off % (2 << 20), 0);
        assert_eq!(virtio_off % (2 << 20), 0);

        let alone = top_of_ram(base, 256 << 20, None, true, true).unwrap();
        assert_eq!(alone.usable_end, (256 << 20) - coverage::REGION_SIZE);
        assert_eq!(alone.fb, None);

        let neither = top_of_ram(base, 256 << 20, None, false, false).unwrap();
        assert_eq!(neither.usable_end, 256 << 20);
        assert_eq!(neither.coverage, None);
    }

    #[test]
    fn a_kernel_without_records_is_not_drained() {
        // A guest kernel of the interface before records: whatever its
        // shared page holds past the reseed bytes is not a buffer, and the
        // monitor neither reads it nor writes it.
        let mut dev = devices(0);
        dev.io = None;
        buffer(&mut dev, &guest_write(3, 0, 10), 0);
        let mut kept = Kept::default();
        dev.drain_io(&mut kept).unwrap();
        assert!(kept.0.is_empty());
        assert_ne!(shared_u32(&dev, pv::SHARED_IO_HEAD), 0);
    }

    #[test]
    fn a_request_holds_no_more_arguments_than_the_kernel_passes_on() {
        // The guest kernel passes eight request arguments to init and
        // drops the rest. A request of eight is laid out as each argument
        // and a NUL. One of nine is refused, and says how many fit.
        let args = |n: usize| -> Vec<String> { (0..n).map(|i| format!("arg{i}")).collect() };
        assert_eq!(pv::REQUEST_ARGS_MAX, 8);
        let request = encode_request(&args(pv::REQUEST_ARGS_MAX)).unwrap();
        assert!(request.starts_with(b"arg0\0arg1\0"));
        assert_eq!(request.iter().filter(|b| **b == 0).count(), 8);
        let refused = encode_request(&args(pv::REQUEST_ARGS_MAX + 1))
            .unwrap_err()
            .to_string();
        assert_eq!(
            refused,
            "the inspection request has 9 arguments; the guest kernel passes on 8"
        );

        // The byte limit and an argument with a NUL are refused as before.
        assert!(encode_request(&["a".repeat(pv::REQUEST_MAX)]).is_err());
        assert!(encode_request(&["a\0b".to_string()]).is_err());
    }

    #[test]
    fn the_devices_keep_the_step_the_timer_was_last_armed_at() {
        // Arming the timer marks the step of the exit that armed it;
        // disarming it, by writing 0, does not.
        let mut dev = devices(0);
        dev.step = 7;
        dev.io_out(pv::PORT_TIMER, &1000u32.to_le_bytes(), &mut Ignore)
            .unwrap();
        assert_eq!(dev.timer_armed_at, Some(7));
        dev.step = 9;
        dev.io_out(pv::PORT_TIMER, &0u32.to_le_bytes(), &mut Ignore)
            .unwrap();
        assert_eq!(dev.timer_armed_at, Some(7));
    }

    #[test]
    fn a_repeated_clock_read_gets_the_clock_each_time() {
        // `rep insl` from the clock port asks for two 4-byte reads in one
        // exit: each gets the low 32 bits of the clock. A single read of
        // two bytes gets the low two.
        let now = 0x1122_3344_5566_7788u64;
        let mut dev = devices(now);
        let mut two_reads = [0u8; 8];
        dev.io_in(pv::PORT_CLOCK, &mut two_reads).unwrap();
        assert_eq!(two_reads, [0x88, 0x77, 0x66, 0x55, 0x88, 0x77, 0x66, 0x55]);

        let mut short = [0u8; 2];
        dev.io_in(pv::PORT_CLOCK, &mut short).unwrap();
        assert_eq!(short, [0x88, 0x77]);
    }

    /// Finding #1425: repeated monitor writes (such as per-slice coverage
    /// clock updates) must NOT accumulate in `monitor_dirty_pages` when dirty
    /// logging is off, and must deduplicate to a single page entry when on.
    #[test]
    fn monitor_dirty_pages_skips_when_off_and_dedups_when_on() {
        let mut dev = devices(0);
        assert!(!dev.dirty_log_enabled);
        for slice in 0u64..2_000 {
            dev.ram_write(RAM_BASE, &slice.to_le_bytes()).unwrap();
        }
        assert_eq!(
            dev.monitor_dirty_pages.len(),
            0,
            "DirtyLog::Off must not accumulate monitor_dirty_pages"
        );

        dev.dirty_log_enabled = true;
        for slice in 0u64..2_000 {
            dev.ram_write(RAM_BASE, &slice.to_le_bytes()).unwrap();
        }
        assert_eq!(
            dev.monitor_dirty_pages.len(),
            1,
            "DirtyLog::On must deduplicate repeated writes to the same header page"
        );
        assert!(dev.monitor_dirty_pages.contains(&0));
    }

    #[test]
    fn wave2_capability_negotiation_shared_timer_and_fast_virtio_isr() {
        let all_caps = pv::TRACE_CAP_BUFFER_SWITCH
            | pv::TRACE_CAP_FAST_VIRTIO
            | pv::TRACE_CAP_SHARED_TIMER
            | pv::TRACE_CAP_BUFFER_EVENTS;

        // 1. Legacy guest (caps == 0): none negotiated even on fast exits cluster.
        let mut legacy = devices(1000);
        legacy.cluster_mode = true;
        legacy.clock_is_exits = true;
        legacy.fast_cluster_exits = true;
        legacy.virtio_fast_path = true;
        legacy
            .ram_write(RAM_BASE + pv::SHARED_INTERFACE, &pv::INTERFACE_VERSION.to_le_bytes())
            .unwrap();
        legacy.io_out_u64(pv::PORT_SETUP, RAM_BASE, &mut Ignore).unwrap();
        assert!(!legacy.fast_virtio);
        assert!(!legacy.shared_timer);
        assert_eq!(legacy.guest_trace_flags(RAM_BASE).unwrap(), 0);

        // 2. Capable guest in branches-clock cluster: FAST_VIRTIO only, NOT SHARED_TIMER/BUFFER_EVENTS.
        let mut branches = devices(1000);
        branches.cluster_mode = true;
        branches.clock_is_exits = false;
        branches.fast_cluster_exits = true;
        branches.virtio_fast_path = true;
        branches
            .ram_write(RAM_BASE + pv::SHARED_INTERFACE, &pv::INTERFACE_VERSION.to_le_bytes())
            .unwrap();
        branches
            .ram_write(RAM_BASE + pv::SHARED_TRACE_FLAGS, &all_caps.to_le_bytes())
            .unwrap();
        branches.io_out_u64(pv::PORT_SETUP, RAM_BASE, &mut Ignore).unwrap();
        assert!(branches.fast_virtio);
        assert!(!branches.shared_timer);
        let br_flags = branches.guest_trace_flags(RAM_BASE).unwrap();
        assert_eq!(br_flags, pv::TRACE_FLAG_FAST_VIRTIO);

        // 3. Capable guest in exits-clock cluster: all Wave 2 flags negotiated.
        let mut dev = devices(1000);
        dev.dirty_log_enabled = true;
        dev.cluster_mode = true;
        dev.clock_is_exits = true;
        dev.fast_cluster_exits = true;
        dev.virtio_fast_path = true;
        dev.ram_write(RAM_BASE + pv::SHARED_INTERFACE, &pv::INTERFACE_VERSION.to_le_bytes())
            .unwrap();
        dev.ram_write(RAM_BASE + pv::SHARED_TRACE_FLAGS, &all_caps.to_le_bytes())
            .unwrap();
        dev.io_out_u64(pv::PORT_SETUP, RAM_BASE, &mut Ignore).unwrap();
        assert!(dev.fast_virtio);
        assert!(dev.shared_timer);
        let flags = dev.guest_trace_flags(RAM_BASE).unwrap();
        assert_eq!(
            flags,
            pv::TRACE_FLAG_BUFFER_SWITCH
                | pv::TRACE_FLAG_FAST_VIRTIO
                | pv::TRACE_FLAG_SHARED_TIMER
                | pv::TRACE_FLAG_BUFFER_EVENTS
        );

        // Shared timer arm + disarm via drain_io().
        dev.step = 5;
        dev.clock.now = 10_000;
        dev.ram_write(RAM_BASE + pv::SHARED_TIMER_PENDING_DELTA, &25_000u64.to_le_bytes())
            .unwrap();
        dev.ram_write(RAM_BASE + pv::SHARED_TIMER_PENDING_DIRTY, &1u32.to_le_bytes())
            .unwrap();
        dev.drain_io(&mut Ignore).unwrap();
        assert_eq!(dev.clock.deadline, Some(35_000));
        assert_eq!(dev.timer_armed_at, Some(5));
        let mut dirty_b = [0u8; 4];
        dev.ram_read(RAM_BASE + pv::SHARED_TIMER_PENDING_DIRTY, &mut dirty_b)
            .unwrap();
        assert_eq!(u32::from_le_bytes(dirty_b), 0);

        // Disarm (delta = 0).
        dev.ram_write(RAM_BASE + pv::SHARED_TIMER_PENDING_DELTA, &0u64.to_le_bytes())
            .unwrap();
        dev.ram_write(RAM_BASE + pv::SHARED_TIMER_PENDING_DIRTY, &1u32.to_le_bytes())
            .unwrap();
        dev.drain_io(&mut Ignore).unwrap();
        assert_eq!(dev.clock.deadline, None);

        // Fast VirtIO ISR bitmask & slot ORing + OOB rejection.
        assert!(dev.publish_fast_virtio_isr(pv::VIRTIO_SLOT_NET, 1).unwrap());
        assert!(dev.publish_fast_virtio_isr(pv::VIRTIO_SLOT_NET, 2).unwrap());
        assert!(dev.publish_fast_virtio_isr(pv::VIRTIO_SLOT_CONSOLE, 1).unwrap());
        assert!(!dev.publish_fast_virtio_isr(pv::VIRTIO_MAX_SLOTS as u32, 1).unwrap());
        assert!(dev.fast_virtio_slot_pending(pv::VIRTIO_SLOT_CONSOLE));
        let mut mask_b = [0u8; 4];
        dev.ram_read(RAM_BASE + pv::SHARED_VIRTIO_ISR_MASK, &mut mask_b)
            .unwrap();
        assert_eq!(
            u32::from_le_bytes(mask_b),
            (1u32 << pv::VIRTIO_SLOT_NET) | (1u32 << pv::VIRTIO_SLOT_CONSOLE)
        );
        let mut net_isr_b = [0u8; 4];
        dev.ram_read(
            RAM_BASE + pv::SHARED_VIRTIO_ISR + u64::from(pv::VIRTIO_SLOT_NET) * 4,
            &mut net_isr_b,
        )
        .unwrap();
        assert_eq!(u32::from_le_bytes(net_isr_b), 3);

        // refresh_negotiated_flags restores cached booleans from shared page.
        dev.fast_virtio = false;
        dev.shared_timer = false;
        dev.refresh_negotiated_flags().unwrap();
        assert!(dev.fast_virtio);
        assert!(dev.shared_timer);

        // complete_delayed_block increments step BEFORE syncing shared timer
        // (matching normal counted exits for timer_armed_at and slack_at) while
        // still using pre-delay clock.now as the deadline base.
        dev.step = 10;
        dev.clock.now = 50_000;
        dev.clock.deadline = None;
        dev.timer_armed_at = None;
        dev.ram_write(RAM_BASE + pv::SHARED_TIMER_PENDING_DELTA, &5_000u64.to_le_bytes())
            .unwrap();
        dev.ram_write(RAM_BASE + pv::SHARED_TIMER_PENDING_DIRTY, &1u32.to_le_bytes())
            .unwrap();
        dev.complete_delayed_block(20_000, &mut Ignore).unwrap();
        assert_eq!(dev.step, 11);
        assert_eq!(dev.timer_armed_at, Some(11));
        assert_eq!(dev.clock.now, 70_000);
        assert_eq!(dev.clock.deadline, Some(55_000));
    }

    #[test]
    fn sched_fuzz_capability_negotiation_legacy_fail_closed_and_seed_update() {
        let caps = pv::TRACE_CAP_SCHED_FUZZ;

        // 1. Default sched_fuzz_ppm == 0 leaves TRACE_FLAG_SCHED_FUZZ unset and
        //    shared-page sched_fuzz bytes untouched on both legacy and capable guests.
        for guest_caps in [0u32, caps] {
            let mut dev = devices(1000);
            dev.ram_write(
                RAM_BASE + pv::SHARED_INTERFACE,
                &pv::INTERFACE_VERSION.to_le_bytes(),
            )
            .unwrap();
            dev.ram_write(
                RAM_BASE + pv::SHARED_TRACE_FLAGS,
                &guest_caps.to_le_bytes(),
            )
            .unwrap();
            dev.io_out_u64(pv::PORT_SETUP, RAM_BASE, &mut Ignore).unwrap();
            assert!(!dev.sched_fuzz);
            assert_eq!(dev.guest_trace_flags(RAM_BASE).unwrap(), 0);
            let mut raw = [0u8; 24];
            dev.ram_read(RAM_BASE + pv::SHARED_SCHED_FUZZ_SEED, &mut raw)
                .unwrap();
            assert_eq!(raw, [0u8; 24]);
            // Disabling on a non-negotiated guest is a no-op; enabling fails closed.
            dev.set_sched_fuzz(42, 0).unwrap();
            assert!(dev.set_sched_fuzz(42, 50_000).is_err());
            assert_eq!(dev.sched_fuzz_events().unwrap(), 0);
        }

        // 2. Enabling sched_fuzz_ppm > 0 on a legacy guest (no TRACE_CAP_SCHED_FUZZ)
        //    must fail closed during PORT_SETUP.
        let mut legacy = devices(1000);
        legacy.sched_fuzz_ppm = 100_000;
        legacy.sched_fuzz_seed = pv::derive_sched_fuzz_seed(7, 1);
        legacy
            .ram_write(
                RAM_BASE + pv::SHARED_INTERFACE,
                &pv::INTERFACE_VERSION.to_le_bytes(),
            )
            .unwrap();
        let err = legacy
            .io_out_u64(pv::PORT_SETUP, RAM_BASE, &mut Ignore)
            .unwrap_err();
        assert!(
            err.to_string().contains("TRACE_CAP_SCHED_FUZZ"),
            "unexpected error: {err:#}"
        );

        // 3. Staging before PORT_SETUP (e.g. warm_ms == 0 branch) applies on setup.
        let mut staged = devices(1000);
        staged.shared = None;
        staged.set_sched_fuzz(0xdead_beef, 333_000).unwrap();
        staged
            .ram_write(
                RAM_BASE + pv::SHARED_INTERFACE,
                &pv::INTERFACE_VERSION.to_le_bytes(),
            )
            .unwrap();
        staged
            .ram_write(RAM_BASE + pv::SHARED_TRACE_FLAGS, &caps.to_le_bytes())
            .unwrap();
        staged
            .io_out_u64(pv::PORT_SETUP, RAM_BASE, &mut Ignore)
            .unwrap();
        assert!(staged.sched_fuzz);
        let mut seed_b = [0u8; 8];
        let mut ppm_b = [0u8; 4];
        staged
            .ram_read(RAM_BASE + pv::SHARED_SCHED_FUZZ_SEED, &mut seed_b)
            .unwrap();
        staged
            .ram_read(RAM_BASE + pv::SHARED_SCHED_FUZZ_PPM, &mut ppm_b)
            .unwrap();
        assert_eq!(u64::from_le_bytes(seed_b), 0xdead_beef);
        assert_eq!(u32::from_le_bytes(ppm_b), 333_000);

        // 4. Capable guest negotiates TRACE_FLAG_SCHED_FUZZ, supports live seed
        //    updates with dirty-page tracking, rejects out-of-range ppm, and
        //    restores negotiated state via refresh_negotiated_flags().
        let mut dev = devices(1000);
        dev.shared = None;
        dev.dirty_log_enabled = true;
        // Before PORT_SETUP, set_sched_fuzz rejects out-of-range rates
        // fail-closed and set_sched_fuzz_pre_setup_infallible stages values.
        assert!(dev.set_sched_fuzz(0x1234_5678, 1_000_001).is_err());
        dev.set_sched_fuzz_pre_setup_infallible(pv::derive_sched_fuzz_seed(99, 3), 250_000);
        dev.ram_write(
            RAM_BASE + pv::SHARED_INTERFACE,
            &pv::INTERFACE_VERSION.to_le_bytes(),
        )
        .unwrap();
        dev.ram_write(RAM_BASE + pv::SHARED_TRACE_FLAGS, &caps.to_le_bytes())
            .unwrap();
        dev.io_out_u64(pv::PORT_SETUP, RAM_BASE, &mut Ignore).unwrap();
        assert!(dev.sched_fuzz);
        assert_eq!(
            dev.guest_trace_flags(RAM_BASE).unwrap(),
            pv::TRACE_FLAG_SCHED_FUZZ
        );
        dev.ram_read(RAM_BASE + pv::SHARED_SCHED_FUZZ_SEED, &mut seed_b)
            .unwrap();
        dev.ram_read(RAM_BASE + pv::SHARED_SCHED_FUZZ_PPM, &mut ppm_b)
            .unwrap();
        assert_eq!(u64::from_le_bytes(seed_b), pv::derive_sched_fuzz_seed(99, 3));
        assert_eq!(u32::from_le_bytes(ppm_b), 250_000);

        // After PORT_SETUP, set_sched_fuzz_pre_setup_infallible leaves guest
        // RAM untouched while set_sched_fuzz updates RAM directly and rejects
        // values > 1_000_000.
        dev.monitor_dirty_pages.clear();
        dev.set_sched_fuzz_pre_setup_infallible(0xdead_beef, 123_456);
        assert!(!dev.monitor_dirty_pages.contains(&0));
        dev.ram_read(RAM_BASE + pv::SHARED_SCHED_FUZZ_SEED, &mut seed_b)
            .unwrap();
        assert_eq!(u64::from_le_bytes(seed_b), pv::derive_sched_fuzz_seed(99, 3));

        assert!(dev.set_sched_fuzz(0x1234_5678, 1_000_001).is_err());
        dev.set_sched_fuzz(0x1234_5678, 1_000_000).unwrap();
        assert!(dev.monitor_dirty_pages.contains(&0));
        dev.ram_read(RAM_BASE + pv::SHARED_SCHED_FUZZ_SEED, &mut seed_b)
            .unwrap();
        dev.ram_read(RAM_BASE + pv::SHARED_SCHED_FUZZ_PPM, &mut ppm_b)
            .unwrap();
        assert_eq!(u64::from_le_bytes(seed_b), 0x1234_5678);
        assert_eq!(u32::from_le_bytes(ppm_b), 1_000_000);

        // Simulated guest perturbation counter increment reads back cleanly.
        dev.ram_write(RAM_BASE + pv::SHARED_SCHED_FUZZ_EVENTS, &17u64.to_le_bytes())
            .unwrap();
        assert_eq!(dev.sched_fuzz_events().unwrap(), 17);

        dev.sched_fuzz = false;
        dev.refresh_negotiated_flags().unwrap();
        assert!(dev.sched_fuzz);
    }

    #[test]
    fn pv_blk_req_propagates_host_io_errors_and_preserves_guest_and_fault_ioerr() {
        let dir = std::env::temp_dir().join(format!(
            "falsim-pv-blk-host-err-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let base_path = dir.join("base.img");
        std::fs::write(&base_path, vec![0x44u8; 4096 * 2]).unwrap();
        let disk = std::sync::Arc::new(std::sync::Mutex::new(
            disk::VirtualDisk::open_unsealed_for_test(disk::DiskOptions {
                capacity_bytes: 1024 * 1024,
                base_image: Some(base_path.clone()),
                expected_base_hash: None,
                spill_dir: Some(dir.clone()),
            })
            .unwrap(),
        ));

        let mut dev = devices(100);
        dev.disk = Some(std::sync::Arc::clone(&disk));
        let req_gpa = RAM_BASE + 0x100;
        let buf_gpa = RAM_BASE + PAGE as u64;

        let write_req = |dev: &mut Devices, op: u32, sector: u64, len: u32| {
            let mut hdr = [0u8; pv::BLK_REQ_SIZE];
            hdr[0..4].copy_from_slice(&op.to_le_bytes());
            hdr[4..8].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
            hdr[8..16].copy_from_slice(&sector.to_le_bytes());
            hdr[16..24].copy_from_slice(&buf_gpa.to_le_bytes());
            hdr[24..28].copy_from_slice(&len.to_le_bytes());
            dev.ram.write(req_gpa - RAM_BASE, &hdr).unwrap();
        };
        let read_status = |dev: &Devices| -> u32 {
            let mut b = [0u8; 4];
            dev.ram.read(req_gpa - RAM_BASE + 4, &mut b).unwrap();
            u32::from_le_bytes(b)
        };

        // 1. Out-of-bounds sector returns guest BLK_STATUS_IOERR.
        let oob_sector = disk.lock().unwrap().sectors();
        write_req(&mut dev, pv::BLK_OP_READ, oob_sector, 512);
        dev.io_out_u64(pv::PORT_BLK_REQ, req_gpa, &mut Ignore)
            .unwrap();
        assert_eq!(read_status(&dev), pv::BLK_STATUS_IOERR);

        // 2. Buffer a 1-sector dirty write at sector 0.
        dev.ram.write(buf_gpa - RAM_BASE, &[0x5Au8; 512]).unwrap();
        write_req(&mut dev, pv::BLK_OP_WRITE, 0, 512);
        dev.io_out_u64(pv::PORT_BLK_REQ, req_gpa, &mut Ignore)
            .unwrap();
        assert_eq!(read_status(&dev), pv::BLK_STATUS_OK);

        // 3. Truncate base image: read and flush must abort with Err, not write BLK_STATUS_IOERR.
        std::fs::write(&base_path, []).unwrap();
        write_req(&mut dev, pv::BLK_OP_READ, 8, 512);
        let read_err = dev
            .io_out_u64(pv::PORT_BLK_REQ, req_gpa, &mut Ignore)
            .expect_err("host base read error must abort PORT_BLK_REQ");
        assert!(
            format!("{read_err:#}").contains("reading base disk image"),
            "unexpected PV read error: {read_err:#}"
        );
        assert_eq!(read_status(&dev), 0xFFFF_FFFF);

        write_req(&mut dev, pv::BLK_OP_FLUSH, 0, 0);
        let flush_err = dev
            .io_out_u64(pv::PORT_BLK_REQ, req_gpa, &mut Ignore)
            .expect_err("host flush error must abort PORT_BLK_REQ");
        assert!(
            format!("{flush_err:#}").contains("reading base disk image"),
            "unexpected PV flush error: {flush_err:#}"
        );
        assert_eq!(read_status(&dev), 0xFFFF_FFFF);

        // 4. Restore base, swap backing file to read-only: write & FUA write must abort with Err.
        std::fs::write(&base_path, vec![0x44u8; 4096 * 2]).unwrap();
        let ro_path = dir.join("ro.bin");
        std::fs::write(&ro_path, vec![0u8; 4096]).unwrap();
        let ro_file = std::fs::File::open(&ro_path).unwrap();
        let orig_fd = disk.lock().unwrap().swap_backing_file_for_test(ro_file);

        write_req(&mut dev, pv::BLK_OP_WRITE, 8, 512);
        let write_err = dev
            .io_out_u64(pv::PORT_BLK_REQ, req_gpa, &mut Ignore)
            .expect_err("host backing write error must abort PORT_BLK_REQ");
        assert!(
            format!("{write_err:#}").contains("writing virtual disk backing block"),
            "unexpected PV write error: {write_err:#}"
        );
        assert_eq!(read_status(&dev), 0xFFFF_FFFF);

        write_req(&mut dev, pv::BLK_OP_WRITE_FUA, 8, 512);
        let fua_err = dev
            .io_out_u64(pv::PORT_BLK_REQ, req_gpa, &mut Ignore)
            .expect_err("host backing FUA write error must abort PORT_BLK_REQ");
        assert!(
            format!("{fua_err:#}").contains("writing virtual disk backing block"),
            "unexpected PV FUA write error: {fua_err:#}"
        );
        assert_eq!(read_status(&dev), 0xFFFF_FFFF);

        // 5. Fault-injected EIO still returns guest BLK_STATUS_IOERR even while backing is RO.
        disk.lock().unwrap().set_faults(disk::DiskFaultConfig {
            seed: 1,
            io_error_ppm: 1_000_000,
            ..Default::default()
        });
        write_req(&mut dev, pv::BLK_OP_WRITE, 8, 512);
        dev.io_out_u64(pv::PORT_BLK_REQ, req_gpa, &mut Ignore)
            .unwrap();
        assert_eq!(read_status(&dev), pv::BLK_STATUS_IOERR);
        assert_eq!(disk.lock().unwrap().stats().io_errors_injected, 1);

        // 6. Legacy PORT_BLK_REQ honors fail_writes_only: reads succeed while
        // WRITE, WRITE_FUA, and FLUSH fail with BLK_STATUS_IOERR (#8315).
        let _ = disk.lock().unwrap().swap_backing_file_for_test(orig_fd);
        disk.lock().unwrap().set_faults(disk::DiskFaultConfig {
            seed: 1,
            io_error_ppm: 1_000_000,
            fail_writes_only: true,
            ..Default::default()
        });
        write_req(&mut dev, pv::BLK_OP_READ, 8, 512);
        dev.io_out_u64(pv::PORT_BLK_REQ, req_gpa, &mut Ignore)
            .unwrap();
        assert_eq!(read_status(&dev), pv::BLK_STATUS_OK);
        assert_eq!(disk.lock().unwrap().stats().io_errors_injected, 1);

        for op in [pv::BLK_OP_WRITE, pv::BLK_OP_WRITE_FUA, pv::BLK_OP_FLUSH] {
            write_req(&mut dev, op, 8, if op == pv::BLK_OP_FLUSH { 0 } else { 512 });
            dev.io_out_u64(pv::PORT_BLK_REQ, req_gpa, &mut Ignore)
                .unwrap();
            assert_eq!(read_status(&dev), pv::BLK_STATUS_IOERR);
        }
        assert_eq!(disk.lock().unwrap().stats().io_errors_injected, 4);

        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
mod machine_tests {
    mod fixed;
    use super::*;

    /// A machine without the dirty log registers its RAM without KVM's
    /// logging flag, and one with the log registers it with the flag.
    #[test]
    fn the_dirty_log_sets_the_ram_slots_flag() {
        assert_eq!(DirtyLog::On.slot_flags(), KVM_MEM_LOG_DIRTY_PAGES);
        assert_eq!(DirtyLog::Off.slot_flags(), 0);
    }

    /// The smallest machine, with no kernel, that shows the guest `cpu`.
    fn config(cpu: CpuModel) -> Config {
        Config {
            kernel: PathBuf::new(),
            initrd: Vec::new(),
            image: None,
            layers: Vec::new(),
            mem_bytes: 64 << 20,
            cmdline: String::new(),
            seed: [0; 32],
            epoch: 0,
            quantum: 1,
            schedule: Schedule::default(),
            cpu,
            clock: ClockSource::Exits,
            preemption: Preemption::AtExits,
            extras: Extras::Absent,
            net: None,
            fb: None,
            disk_mib: None,
            disk_image: None,
            disk_image_hash: None,
            disk_dir: None,
            disk_attached: false,
            sources: None,
            nested_kvm: false,
            x86_nested_phys_bits: None,
            coverage: false,
            virtio_devices: false,
            virtio_devices_v2: false,
            fast_cluster_exits: false,
            virtio_fast_path: false,
            fast_restart: false,
            sched_fuzz_ppm: 0,
            sched_fuzz_seed: None,
            root_blk: None,
            root_blk_hash: None,
        }
    }

    /// A machine created without the dirty log refuses to list dirty
    /// pages instead of answering with none, so a keyframe or checkpoint
    /// asked of one fails loudly. The machine shows the guest the CPU
    /// model a run that asks for none gets on this host: v3, or v3-compat
    /// on a host without ERMS or PREFETCHW. Needs /dev/kvm; without one
    /// the test says so and passes.
    #[test]
    fn a_machine_without_the_dirty_log_refuses_to_list_dirty_pages() {
        let Ok(kvm) = kvm::open() else {
            eprintln!("skipped: /dev/kvm does not open");
            return;
        };
        let config = config(cpu::default_model(&kvm).unwrap());
        let mut off = Machine::create(&config, DirtyLog::Off).unwrap();
        let err = off.dirty_pages().unwrap_err();
        assert!(err.to_string().contains("without a dirty log"), "{err}");

        let mut on = Machine::create(&config, DirtyLog::On).unwrap();
        assert!(on.dirty_pages().unwrap().is_empty());
    }

    /// A machine that has not run takes back the state read from it, and
    /// its vCPU reports no performance counter capabilities, under the
    /// default CPU model and the host's. Under the default model the vCPU
    /// reports no IA32_ARCH_CAPABILITIES either. A keyframe holds every
    /// MSR KVM reads, and a restore sets each one, so an MSR that KVM
    /// starts at a value it then refuses to be given fails every restore:
    /// an Intel host's IA32_PERF_CAPABILITIES on a Linux before 6.13 is
    /// one. Needs /dev/kvm; without one the test says so and passes.
    #[test]
    fn a_new_machine_takes_back_the_state_read_from_it() {
        let Ok(kvm) = kvm::open() else {
            eprintln!("skipped: /dev/kvm does not open");
            return;
        };
        let default = cpu::default_model(&kvm).unwrap();
        for model in [default, CpuModel::Host] {
            let mut m = Machine::create(&config(model), DirtyLog::Off).unwrap();
            let (cpu, irqchips, devices) = m.state().unwrap();
            let msr = |wanted: u32| {
                let found = cpu.msrs.iter().find(|(index, _)| *index == wanted);
                found.map(|(_, value)| *value)
            };

            // The VM has no counters, so the MSR is 0 wherever KVM reads it.
            if let Some(value) = msr(cpu::IA32_PERF_CAPABILITIES) {
                assert_eq!(value, 0, "{model:?}");
            }

            // The default model's CPUID hides IA32_ARCH_CAPABILITIES, so
            // the MSR is 0 there too. The host model's may show the MSR.
            if let (true, Some(value)) = (model == default, msr(cpu::IA32_ARCH_CAPABILITIES)) {
                assert_eq!(value, 0, "{model:?}");
            }

            m.apply_state(&cpu, &irqchips, &devices)
                .unwrap_or_else(|e| panic!("{model:?}: {e:#}"));
        }
    }

    /// Finding #1425: repeated `set_coverage_now` calls stay empty under
    /// `DirtyLog::Off` and deduplicate to a single page under `DirtyLog::On`.
    #[test]
    fn set_coverage_now_keeps_monitor_dirty_pages_bounded() {
        let Ok(kvm) = kvm::open() else {
            eprintln!("skipped: /dev/kvm does not open");
            return;
        };
        let mut cfg = config(cpu::default_model(&kvm).unwrap());
        cfg.coverage = true;

        let mut off = Machine::create(&cfg, DirtyLog::Off).unwrap();
        for i in 0u64..1_500 {
            off.set_coverage_now(i * 1_000).unwrap();
        }
        assert_eq!(off.dev.monitor_dirty_pages.len(), 0);

        let mut on = Machine::create(&cfg, DirtyLog::On).unwrap();
        for i in 0u64..1_500 {
            on.set_coverage_now(i * 1_000).unwrap();
        }
        assert_eq!(on.dev.monitor_dirty_pages.len(), 1);
    }

    #[test]
    fn enable_dirty_log_captures_zeroed_boot_pages_and_sticky_rewinds_match_exact_ram() {
        let Ok(kvm) = kvm::open() else {
            eprintln!("skipped: /dev/kvm does not open");
            return;
        };
        let mut cfg = config(cpu::default_model(&kvm).unwrap());
        cfg.coverage = true;
        cfg.virtio_devices = true;
        let mut m = Machine::create(&cfg, DirtyLog::Off).expect("create DirtyLog::Off machine");

        // Simulate boot writing page 4 and marking boot_written.
        let boot_page: usize = 4;
        m.dev
            .ram
            .write(boot_page as u64 * PAGE_SIZE as u64, &[0xAB; 64])
            .unwrap();
        m.checkpoints.boot_written = Some(m.dev.ram.clone_written_bitmap());

        // Simulate DirtyLog::Off guest execution: zero out the boot-written page,
        // and write non-zero bytes into page 10 and page 12 without marking `ram.written`.
        m.dev.ram.as_mut_slice()[boot_page * PAGE_SIZE..(boot_page + 1) * PAGE_SIZE].fill(0);
        m.dev.ram.as_mut_slice()[10 * PAGE_SIZE..10 * PAGE_SIZE + 32].fill(0x33);
        m.dev.ram.as_mut_slice()[12 * PAGE_SIZE..12 * PAGE_SIZE + 32].fill(0x44);

        // Transition DirtyLog::Off -> DirtyLog::On (and verify idempotency).
        m.enable_dirty_log().expect("enable_dirty_log");
        m.enable_dirty_log()
            .expect("second enable_dirty_log is a no-op");
        assert_eq!(m.dirty_log, DirtyLog::On);
        assert!(m.dev.dirty_log_enabled);

        let root = m.checkpoint().expect("root checkpoint after enable_dirty_log");
        let root_hash = m.ram_hash();

        // Mutate boot_page (non-zero again) and page 10, take child checkpoint F1.
        m.dev
            .ram_write(RAM_BASE + boot_page as u64 * PAGE_SIZE as u64, &[0xEF; 16])
            .unwrap();
        m.dev
            .ram_write(RAM_BASE + 10 * PAGE_SIZE as u64, &[0x77; 16])
            .unwrap();
        m.checkpoints.guest_ran_since_sync = true;
        let f1 = m.checkpoint().expect("child checkpoint F1");
        let f1_hash = m.ram_hash();
        assert_ne!(f1_hash, root_hash);

        // Mutate page 12, then rewind back to F1, then back to root, then forward to F1,
        // repeating past HOT_COLD_REPROTECT_THRESHOLD to exercise selective re-protection.
        for cycle in 0..10u8 {
            m.dev
                .ram_write(
                    RAM_BASE + 12 * PAGE_SIZE as u64,
                    &[cycle.wrapping_add(1); 16],
                )
                .unwrap();
            m.checkpoints.guest_ran_since_sync = true;
            m.rewind_local(f1).expect("rewind to F1");
            assert_eq!(m.ram_hash(), f1_hash, "cycle {cycle}: F1 RAM hash mismatch");

            m.checkpoints.guest_ran_since_sync = true;
            m.rewind_local(root).expect("rewind to root");
            assert_eq!(
                m.ram_hash(),
                root_hash,
                "cycle {cycle}: root RAM hash mismatch"
            );
            // Verify zeroed boot_page stayed zero (not reverted to stale 0xAB boot bytes).
            assert!(
                memory::page_is_zero(
                    &m.dev.ram.as_slice()[boot_page * PAGE_SIZE..(boot_page + 1) * PAGE_SIZE]
                ),
                "cycle {cycle}: zeroed boot page must remain zero after rewind to root"
            );

            m.checkpoints.guest_ran_since_sync = true;
            m.rewind_local(f1).expect("forward rewind to F1");
            assert_eq!(
                m.ram_hash(),
                f1_hash,
                "cycle {cycle}: forward F1 hash mismatch"
            );
        }
    }

    /// Review #2042 finding #7986: clearing a cold sticky dirty bit on rewind
    /// must retain both `ram.written` (for full keyframes after
    /// `checkpoint_forked`) and `keyframe_dirty_pages` (for zero-override delta
    /// keyframes when the guest re-zeroed a page before rewinding).
    #[test]
    fn cold_reprotect_preserves_forked_full_keyframe_and_zero_delta_override() {
        let Ok(kvm) = kvm::open() else {
            eprintln!("skipped: /dev/kvm does not open");
            return;
        };
        let cfg = config(cpu::default_model(&kvm).unwrap());
        let [timer_lo, timer_hi] = pv::PORT_TIMER.to_le_bytes();
        const CODE_AT: u64 = 0x1000;
        const RFLAGS_RESERVED: u64 = 0x2;

        // Scenario 1: guest writes 0x55 to previously untouched page 5 (0x5000),
        // takes `checkpoint_forked`, runs a no-op exit without touching page 5,
        // rewinds to the fork (cold_streaks[5] == 0 triggers re-protect), then
        // captures a full keyframe and restores it.
        {
            let mut m = Machine::create(&cfg, DirtyLog::On).unwrap();
            // mov byte ptr [0x5000], 0x55; mov dx, PORT_TIMER; out dx, al; out dx, al; jmp $
            let code: [u8; 13] = [
                0xc6, 0x06, 0x00, 0x50, 0x55, // mov byte ptr [0x5000], 0x55
                0xba, timer_lo, timer_hi, // mov dx, PORT_TIMER
                0xee, // out dx, al (step 1)
                0xee, // out dx, al (step 2, page 5 untouched)
                0xeb, 0xfe, // jmp $
                0x90,
            ];
            m.dev.ram.write(CODE_AT, &code).unwrap();
            let mut sregs = m.vcpu.get_sregs().unwrap();
            sregs.cs.base = 0;
            sregs.cs.selector = 0;
            sregs.ds.base = 0;
            sregs.ds.selector = 0;
            m.vcpu.set_sregs(&sregs).unwrap();
            m.vcpu
                .set_regs(&kvm_bindings::kvm_regs {
                    rip: CODE_AT,
                    rflags: RFLAGS_RESERVED,
                    ..Default::default()
                })
                .unwrap();

            assert_eq!(m.run(Some(1), &mut Ignore).unwrap(), Outcome::Paused);
            assert_eq!(m.dev.ram.as_slice()[0x5000], 0x55);
            let (cp_fork, _held) = m.checkpoint_forked().unwrap();
            assert_eq!(m.run(Some(2), &mut Ignore).unwrap(), Outcome::Paused);
            m.rewind_local(cp_fork).unwrap();

            let mut pages = PagesInMemory::default();
            let kf_full = m.keyframe(&mut pages, None).unwrap();
            let restored = Machine::restore(&cfg, &[kf_full], &pages, &[], DirtyLog::Off).unwrap();
            assert_eq!(
                restored.dev.ram.as_slice()[0x5000],
                0x55,
                "full keyframe after cold re-protect of checkpoint_forked page must retain 0x55"
            );
        }

        // Scenario 2: cp0 has zero page 6 (0x6000); guest writes 1 -> full kf1;
        // guest writes 0 -> rewind to cp0 (equal zero page triggers cold
        // re-protect); delta kf2 over kf1 must still record the zero override.
        {
            let mut m = Machine::create(&cfg, DirtyLog::On).unwrap();
            let code: [u8; 18] = [
                0xba, timer_lo, timer_hi, // mov dx, PORT_TIMER
                0xc6, 0x06, 0x00, 0x60, 0x01, // mov byte ptr [0x6000], 0x01
                0xee, // out dx, al (step 1: page 6 == 1)
                0xc6, 0x06, 0x00, 0x60, 0x00, // mov byte ptr [0x6000], 0x00
                0xee, // out dx, al (step 2: page 6 == 0)
                0xeb, 0xfe, // jmp $
                0x90,
            ];
            m.dev.ram.write(CODE_AT, &code).unwrap();
            let mut sregs = m.vcpu.get_sregs().unwrap();
            sregs.cs.base = 0;
            sregs.cs.selector = 0;
            sregs.ds.base = 0;
            sregs.ds.selector = 0;
            m.vcpu.set_sregs(&sregs).unwrap();
            m.vcpu
                .set_regs(&kvm_bindings::kvm_regs {
                    rip: CODE_AT,
                    rflags: RFLAGS_RESERVED,
                    ..Default::default()
                })
                .unwrap();

            let cp0 = m.checkpoint().unwrap();
            assert_eq!(m.run(Some(1), &mut Ignore).unwrap(), Outcome::Paused);
            assert_eq!(m.dev.ram.as_slice()[0x6000], 0x01);

            let mut pages = PagesInMemory::default();
            let kf1 = m.keyframe(&mut pages, None).unwrap();

            assert_eq!(m.run(Some(2), &mut Ignore).unwrap(), Outcome::Paused);
            assert_eq!(m.dev.ram.as_slice()[0x6000], 0x00);

            m.rewind_local(cp0).unwrap();
            let kf2 = m.keyframe(&mut pages, Some(kf1.step)).unwrap();

            let restored =
                Machine::restore(&cfg, &[kf1, kf2], &pages, &[], DirtyLog::Off).unwrap();
            assert_eq!(
                restored.dev.ram.as_slice()[0x6000],
                0x00,
                "delta keyframe after cold re-protect of re-zeroed page must override 0x01 back to 0x00"
            );
        }

        // Scenario 3 (review #2043 finding #7997): checkpoint A has P=0; guest
        // writes P=1 -> K1; guest writes P=0 -> copied checkpoint B (P matches
        // ancestor A so bytes are not copied, yet B must still record P in
        // `B.keyframe_dirty_pages`); advance and capture K2 (draining KVM and
        // clearing live `keyframe_dirty_pages`); rewind to B and capture K3
        // over K1 -> K3 must still override P=1 back to P=0.
        {
            let mut m = Machine::create(&cfg, DirtyLog::On).unwrap();
            let code: [u8; 18] = [
                0xba, timer_lo, timer_hi, // mov dx, PORT_TIMER
                0xc6, 0x06, 0x00, 0x70, 0x01, // mov byte ptr [0x7000], 0x01
                0xee, // out dx, al (step 1: page 7 == 1)
                0xc6, 0x06, 0x00, 0x70, 0x00, // mov byte ptr [0x7000], 0x00
                0xee, // out dx, al (step 2: page 7 == 0)
                0xee, // out dx, al (step 3: page 7 still 0)
                0xeb, 0xfe, // jmp $
            ];
            m.dev.ram.write(CODE_AT, &code).unwrap();
            let mut sregs = m.vcpu.get_sregs().unwrap();
            sregs.cs.base = 0;
            sregs.cs.selector = 0;
            sregs.ds.base = 0;
            sregs.ds.selector = 0;
            m.vcpu.set_sregs(&sregs).unwrap();
            m.vcpu
                .set_regs(&kvm_bindings::kvm_regs {
                    rip: CODE_AT,
                    rflags: RFLAGS_RESERVED,
                    ..Default::default()
                })
                .unwrap();

            let _cp_a = m.checkpoint().unwrap();
            assert_eq!(m.run(Some(1), &mut Ignore).unwrap(), Outcome::Paused);
            assert_eq!(m.dev.ram.as_slice()[0x7000], 0x01);

            let mut pages = PagesInMemory::default();
            let kf1 = m.keyframe(&mut pages, None).unwrap();

            assert_eq!(m.run(Some(2), &mut Ignore).unwrap(), Outcome::Paused);
            assert_eq!(m.dev.ram.as_slice()[0x7000], 0x00);
            let cp_b = m.checkpoint().unwrap();

            assert_eq!(m.run(Some(3), &mut Ignore).unwrap(), Outcome::Paused);
            let _kf2 = m.keyframe(&mut pages, Some(kf1.step)).unwrap();

            m.rewind_local(cp_b).unwrap();
            let kf3 = m.keyframe(&mut pages, Some(kf1.step)).unwrap();
            let restored =
                Machine::restore(&cfg, &[kf1, kf3], &pages, &[], DirtyLog::Off).unwrap();
            assert_eq!(
                restored.dev.ram.as_slice()[0x7000],
                0x00,
                "copied checkpoint B matching ancestor A must still retain P in keyframe_dirty_pages over K1"
            );
        }
    }

    /// Review #2042 finding #7996: `enable_dirty_log_transition` + `disable_dirty_log`
    /// cleanly rolls back a freshly promoted machine and refuses disabling once
    /// checkpoints are live.
    #[test]
    fn disable_dirty_log_reverts_promoted_machine_and_rejects_live_checkpoints() {
        let Ok(kvm) = kvm::open() else {
            eprintln!("skipped: /dev/kvm does not open");
            return;
        };
        let cfg = config(cpu::default_model(&kvm).unwrap());
        let mut m = Machine::create(&cfg, DirtyLog::Off).unwrap();

        assert!(m.enable_dirty_log_transition().unwrap());
        assert!(!m.enable_dirty_log_transition().unwrap());
        assert_eq!(m.dirty_log, DirtyLog::On);

        m.disable_dirty_log().unwrap();
        assert_eq!(m.dirty_log, DirtyLog::Off);
        assert!(!m.dev.dirty_log_enabled);
        assert!(m.dirty_pages().is_err());

        assert!(m.enable_dirty_log_transition().unwrap());
        let _cp = m.checkpoint().unwrap();
        assert!(
            m.disable_dirty_log().is_err(),
            "disable_dirty_log must fail closed while checkpoints are live"
        );
    }

    /// Finding #1417: if `Pages::get` fails while staging `Source::Origin`
    /// pages in `Machine::rewind`, live guest RAM and the checkpoint anchor
    /// must remain completely untouched.
    #[test]
    fn rewind_with_failing_origin_pages_leaves_ram_and_anchor_untouched() {
        struct FailingPages;
        impl snapshot::Pages for FailingPages {
            fn put_all(&mut self, _pages: &[&[u8]]) -> Result<Vec<[u8; 32]>> {
                anyhow::bail!("injected put_all failure")
            }
            fn get(&self, _hash: &[u8; 32], _out: &mut [u8]) -> Result<()> {
                anyhow::bail!("injected origin page read failure")
            }
        }

        let Ok(kvm) = kvm::open() else {
            eprintln!("skipped: /dev/kvm does not open");
            return;
        };
        let cfg = config(cpu::default_model(&kvm).unwrap());
        let mut m = Machine::create(&cfg, DirtyLog::On).unwrap();

        let page_idx = 16usize;
        let page_gpa = RAM_BASE + (page_idx * PAGE_SIZE) as u64;
        // Anchor machine to a Restored origin whose page 16 is non-zero and
        // NOT in `origin_pages` cache, then take cp1.
        m.dev.ram_write(page_gpa, &[0x11; PAGE_SIZE]).unwrap();
        let _ = m.dirty_pages().unwrap();
        m.origin = Origin::Restored(vec![(page_idx as u32, [0x42; 32])]);
        m.checkpoints.since.clear();
        let cp1 = m.checkpoint().unwrap();

        // Dirty page 16 after cp1 and take cp2 so cp2 is now the anchor.
        m.dev.ram_write(page_gpa, &[0xDD; PAGE_SIZE]).unwrap();
        let cp2 = m.checkpoint().unwrap();
        let hash_before = m.ram_hash();

        // Rewinding to cp1 requires page 16 from `Source::Origin`, which fails.
        assert!(
            m.rewind(cp1, &FailingPages).is_err(),
            "rewind must fail when Pages::get errors"
        );
        assert_eq!(
            m.ram_hash(),
            hash_before,
            "failed rewind must not mutate a single byte of guest RAM"
        );
        assert!(
            m.release_checkpoint(cp2).is_err(),
            "cp2 must still be the active anchor after failed rewind to cp1"
        );
    }

    /// Notes that a nested KVM test cannot run here, and why, or fails where
    /// such tests must run (see `skip` in falsim-core's nested_kvm_x86 tests).
    fn skip_nested<T>(reason: &str) -> Option<T> {
        let required = std::env::var("FALSIM_REQUIRE_NESTED_KVM").is_ok_and(|v| v == "1");
        assert!(!required, "FALSIM_REQUIRE_NESTED_KVM=1, but {reason}");
        eprintln!("skipped: {reason}");
        None
    }

    const SVM_HSAVE_GPA: u64 = 0x20000;
    const SVM_VMCB12_GPA: u64 = 0x21000;
    const SVM_L1_CODE_GPA: u64 = 0x30000;
    const SVM_L2_CODE_GPA: u64 = 0x31000;
    const SVM_L2_STACK_GPA: u64 = 0x38ff0;

    /// A machine whose L1 code runs `l2_code` under AMD SVM: `vmrun`, then
    /// `out 0xe9, 0xee`. None, having said why, on a host without it.
    fn svm_machine(l2_code: &[u8]) -> Result<Option<Machine>> {
        let Ok(kvm) = kvm::open() else {
            return Ok(skip_nested("/dev/kvm does not open"));
        };
        if cpu::cpuid(&kvm, CpuModel::Host, cpu::Nested::NEW).is_err() {
            return Ok(skip_nested("the host does not support x86_64 nested KVM"));
        }

        let mut cfg = config(CpuModel::Host);
        cfg.nested_kvm = true;
        let mut m = Machine::create(&cfg, DirtyLog::On)?;
        let Some(blank) = m.blank_nested_state.as_ref() else {
            panic!("nested_kvm=true machine must capture blank_nested_state");
        };
        if blank.format != KVM_STATE_NESTED_FORMAT_SVM {
            // Not a requirement that can go missing: Intel has no VMRUN.
            eprintln!("skipped: the host is not AMD");
            return Ok(None);
        }

        const MSR_VM_HSAVE_PA: u32 = 0xc001_0117;
        const EFER_SVME: u64 = 1 << 12;

        // Identity-map the first 1 GiB (2 MiB pages) and install the boot GDT.
        m.dev.ram_write(PML4, &(PDPT | 0x3).to_le_bytes())?;
        m.dev.ram_write(PDPT, &(PD | 0x3).to_le_bytes())?;
        for i in 0u64..512 {
            let pde = (i << 21) | 0x83;
            m.dev.ram_write(PD + i * 8, &pde.to_le_bytes())?;
        }
        for (i, &entry) in cpu::GDT_ENTRIES.iter().enumerate() {
            m.dev
                .ram_write(GDT + (i as u64) * 8, &entry.to_le_bytes())?;
        }

        // L1 code: mov eax, SVM_VMCB12_GPA; vmrun; mov al, 0xee; out 0xe9, al
        let l1_code: [u8; 12] = [
            0xb8, 0x00, 0x10, 0x02, 0x00, 0x0f, 0x01, 0xd8, 0xb0, 0xee, 0xe6, 0xe9,
        ];
        m.dev.ram_write(SVM_L1_CODE_GPA, &l1_code)?;

        // VMCB12 clears the IOIO intercept, so each `out` of the L2 code exits
        // straight to L0 KVM_RUN while `is_guest_mode(vcpu)` is true.
        m.dev.ram_write(SVM_L2_CODE_GPA, l2_code)?;

        cpu::setup_sregs(&m.vcpu)?;
        cpu::setup_regs(&m.vcpu, SVM_L1_CODE_GPA)?;
        cpu::setup_fpu(&m.vcpu)?;
        cpu::setup_msrs(&m.vcpu)?;

        let mut sregs = m.vcpu.get_sregs()?;
        sregs.efer |= EFER_SVME;
        m.vcpu.set_sregs(&sregs)?;
        let hsave_msr = kvm_bindings::Msrs::from_entries(&[kvm_bindings::kvm_msr_entry {
            index: MSR_VM_HSAVE_PA,
            data: SVM_HSAVE_GPA,
            ..Default::default()
        }])?;
        assert_eq!(m.vcpu.set_msrs(&hsave_msr)?, 1);

        // Populate minimal architectural 4 KiB VMCB12 for 64-bit L2 guest.
        let mut vmcb = vec![0u8; 4096];
        let put_u16 = |b: &mut [u8], off: usize, v: u16| b[off..off + 2].copy_from_slice(&v.to_le_bytes());
        let put_u32 = |b: &mut [u8], off: usize, v: u32| b[off..off + 4].copy_from_slice(&v.to_le_bytes());
        let put_u64 = |b: &mut [u8], off: usize, v: u64| b[off..off + 8].copy_from_slice(&v.to_le_bytes());
        put_u32(&mut vmcb, 0x010, 1); // INTERCEPT_VMRUN (required by KVM)
        put_u32(&mut vmcb, 0x058, 1); // ASID = 1
        let write_seg = |b: &mut [u8], off: usize, sel: u16, attrib: u16, limit: u32, base: u64| {
            put_u16(b, off, sel);
            put_u16(b, off + 2, attrib);
            put_u32(b, off + 4, limit);
            put_u64(b, off + 8, base);
        };
        write_seg(&mut vmcb, 0x400, 0x10, 0x0c93, 0xffff_ffff, 0); // ES
        write_seg(&mut vmcb, 0x410, 0x08, 0x0a9b, 0xffff_ffff, 0); // CS (64-bit)
        write_seg(&mut vmcb, 0x420, 0x10, 0x0c93, 0xffff_ffff, 0); // SS
        write_seg(&mut vmcb, 0x430, 0x10, 0x0c93, 0xffff_ffff, 0); // DS
        write_seg(
            &mut vmcb,
            0x460,
            0,
            0,
            (cpu::GDT_ENTRIES.len() * 8 - 1) as u32,
            GDT,
        ); // GDTR
        write_seg(&mut vmcb, 0x480, 0, 0, 7, IDT); // IDTR
        put_u64(&mut vmcb, 0x4d0, sregs.efer);
        put_u64(&mut vmcb, 0x548, sregs.cr4);
        put_u64(&mut vmcb, 0x550, sregs.cr3);
        put_u64(&mut vmcb, 0x558, sregs.cr0);
        put_u64(&mut vmcb, 0x560, 0x400); // DR7
        put_u64(&mut vmcb, 0x568, 0xffff_0ff0); // DR6
        put_u64(&mut vmcb, 0x570, 0x2); // RFLAGS
        put_u64(&mut vmcb, 0x578, SVM_L2_CODE_GPA); // RIP
        put_u64(&mut vmcb, 0x5d8, SVM_L2_STACK_GPA); // RSP
        put_u64(&mut vmcb, 0x668, 0x0007_0406_0007_0406); // g_pat
        m.dev.ram_write(SVM_VMCB12_GPA, &vmcb)?;
        Ok(Some(m))
    }

    /// Exercises a live x86_64 AMD SVM vCPU actively stopped inside L2 guest
    /// mode (`KVM_STATE_NESTED_GUEST_MODE`, 4224-byte `vmcb12` payload):
    ///   - live `GUEST_MODE` -> `GUEST_MODE` in-place `rewind()` (`rewind_local`)
    ///   - live `GUEST_MODE` -> non-nested `pre_l2` in-place `rewind()`
    ///   - stage-then-commit rejection of cross-vendor / missing `nested_state`
    ///     while live in `GUEST_MODE` without mutating live vCPU state.
    #[test]
    fn nested_svm_live_guest_mode_in_place_restore_and_rewind() {
        // out 0xe9, 0x42; out 0xe9, 0x43; vmmcall
        let l2_code: [u8; 11] = [
            0xb0, 0x42, 0xe6, 0xe9, 0xb0, 0x43, 0xe6, 0xe9, 0x0f, 0x01, 0xd9,
        ];
        let Some(mut m) = svm_machine(&l2_code).unwrap() else {
            return;
        };

        let nested_flags_and_len = |machine: &Machine| -> (u16, usize) {
            let (cpu_s, _, _) = machine.state().unwrap();
            let ns = cpu_s.nested_state.expect("nested_state present");
            let flags = u16::from_le_bytes(ns[0..2].try_into().unwrap());
            (flags, ns.len())
        };

        // 1. Pre-L2 checkpoint: not in guest mode, header-only 128 bytes.
        let (flags_pre, len_pre) = nested_flags_and_len(&m);
        assert_eq!(flags_pre & KVM_STATE_NESTED_GUEST_MODE, 0);
        assert_eq!(len_pre, X86_NESTED_STATE_HDR_LEN);
        let cp_pre = m.checkpoint().unwrap();

        // 2. Run L1 VMRUN -> L2 first `out 0xe9, 0x42` -> L0 exit while LIVE in GUEST_MODE.
        let exit1 = m.vcpu.run().unwrap();
        assert!(matches!(exit1, VcpuExit::IoOut(0xe9, data) if data == [0x42]));
        let (flags_l2, len_l2) = nested_flags_and_len(&m);
        assert_ne!(flags_l2 & KVM_STATE_NESTED_GUEST_MODE, 0);
        assert_eq!(len_l2, X86_NESTED_STATE_VMCS12_LEN);
        let cp_l2_1 = m.checkpoint().unwrap();
        let rip_l2_1 = m.vcpu.get_regs().unwrap().rip;

        // 3. Advance L2 to the second `out 0xe9, 0x43` (still LIVE in GUEST_MODE).
        let exit2 = m.vcpu.run().unwrap();
        assert!(matches!(exit2, VcpuExit::IoOut(0xe9, data) if data == [0x43]));
        let (flags_l2_2, len_l2_2) = nested_flags_and_len(&m);
        assert_ne!(flags_l2_2 & KVM_STATE_NESTED_GUEST_MODE, 0);
        assert_eq!(len_l2_2, X86_NESTED_STATE_VMCS12_LEN);
        assert!(m.vcpu.get_regs().unwrap().rip > rip_l2_1);

        // 4. Live GUEST_MODE -> GUEST_MODE in-place rewind back to `cp_l2_1`:
        //    must stay in GUEST_MODE at `rip_l2_1` and replay `out 0xe9, 0x43`.
        m.rewind_local(cp_l2_1).unwrap();
        let (flags_after_l2_rw, len_after_l2_rw) = nested_flags_and_len(&m);
        assert_ne!(flags_after_l2_rw & KVM_STATE_NESTED_GUEST_MODE, 0);
        assert_eq!(len_after_l2_rw, X86_NESTED_STATE_VMCS12_LEN);
        assert_eq!(m.vcpu.get_regs().unwrap().rip, rip_l2_1);
        let exit2_again = m.vcpu.run().unwrap();
        assert!(matches!(exit2_again, VcpuExit::IoOut(0xe9, data) if data == [0x43]));

        // 5. Stage-then-commit rejection while LIVE in GUEST_MODE: cross-vendor
        //    VMX blob and missing nested_state must both fail before mutating
        //    the live vCPU, leaving GUEST_MODE and RIP intact.
        let (live_cpu, live_irq, live_dev) = m.state().unwrap();
        let live_rip_before_err = m.vcpu.get_regs().unwrap().rip;
        let mut bad_vmx_cpu = live_cpu.clone();
        let mut vmx_hdr = vec![0u8; X86_NESTED_STATE_HDR_LEN];
        vmx_hdr[2..4].copy_from_slice(&KVM_STATE_NESTED_FORMAT_VMX.to_le_bytes());
        vmx_hdr[4..8].copy_from_slice(&(X86_NESTED_STATE_HDR_LEN as u32).to_le_bytes());
        bad_vmx_cpu.nested_state = Some(vmx_hdr);
        let vmx_err = m.apply_state(&bad_vmx_cpu, &live_irq, &live_dev).unwrap_err();
        assert!(
            vmx_err.to_string().contains("format"),
            "unexpected error for cross-vendor nested state: {vmx_err:#}"
        );
        let mut missing_ns_cpu = live_cpu.clone();
        missing_ns_cpu.nested_state = None;
        let missing_err = m
            .apply_state(&missing_ns_cpu, &live_irq, &live_dev)
            .unwrap_err();
        assert!(
            missing_err.to_string().contains("missing required x86 nested"),
            "unexpected error for missing nested state: {missing_err:#}"
        );
        let (flags_after_err, len_after_err) = nested_flags_and_len(&m);
        assert_ne!(flags_after_err & KVM_STATE_NESTED_GUEST_MODE, 0);
        assert_eq!(len_after_err, X86_NESTED_STATE_VMCS12_LEN);
        assert_eq!(m.vcpu.get_regs().unwrap().rip, live_rip_before_err);

        // 6. Live GUEST_MODE -> non-nested `cp_pre` in-place rewind:
        //    must leave GUEST_MODE (header-only 128 bytes), reset the SVM MMU
        //    so `vmcb01` does not spin on stale `nested_cr3`, restore L1 RIP,
        //    and re-execute L1 VMRUN -> L2 `out 0xe9, 0x42`.
        m.rewind_local(cp_pre).unwrap();
        let (flags_after_pre, len_after_pre) = nested_flags_and_len(&m);
        assert_eq!(flags_after_pre & KVM_STATE_NESTED_GUEST_MODE, 0);
        assert_eq!(len_after_pre, X86_NESTED_STATE_HDR_LEN);
        assert_eq!(m.vcpu.get_regs().unwrap().rip, SVM_L1_CODE_GPA);
        let exit1_again = m.vcpu.run().unwrap();
        assert!(matches!(exit1_again, VcpuExit::IoOut(0xe9, data) if data == [0x42]));
        let (flags_reentered, len_reentered) = nested_flags_and_len(&m);
        assert_ne!(flags_reentered & KVM_STATE_NESTED_GUEST_MODE, 0);
        assert_eq!(len_reentered, X86_NESTED_STATE_VMCS12_LEN);
    }

    #[test]
    fn nested_svm_rewind_drops_the_old_nested_page_tables() {
        assert_inner_guest_follows_a_rewind(|_| Ok(())).unwrap();
    }

    /// As on a Hyper-V host, where a second vCPU holds the node's page tables.
    #[test]
    fn nested_svm_rewind_with_a_second_vcpu_drops_the_old_nested_page_tables() {
        if !shadow::renews_roots() {
            skip_nested::<()>("the host's KVM cannot keep a second vCPU's page tables new");
            return;
        }
        assert_inner_guest_follows_a_rewind(|m| {
            if m.shadow.as_ref().is_some_and(|shadow| shadow.witness.is_some()) {
                return Ok(()); // This is such a host.
            }
            let cpuid = m.vcpu.get_cpuid2(kvm_bindings::KVM_MAX_CPUID_ENTRIES)?;
            m.shadow = Some(shadow::ShadowPages::with_witness(&m.vm, &cpuid)?);
            Ok(())
        })
        .unwrap();
    }

    /// A rewind that changes the nested page tables behind KVM's back: the
    /// inner guest must run on the tables the machine has after it.
    fn assert_inner_guest_follows_a_rewind(
        prepare: impl FnOnce(&mut Machine) -> Result<()>,
    ) -> Result<()> {
        const NPT: u64 = 0x22000;
        const NPT_PDPT: u64 = 0x23000;
        const NPT_PD: u64 = 0x24000;
        const NPT_PT: u64 = 0x25000;
        const BEFORE: u64 = 0x40000;
        const AFTER: u64 = 0x41000;
        /// Present, writable, user.
        const TABLE: u64 = 0x7;
        const LARGE: u64 = 0x80;
        // mov al, [0x200000]; out 0xe9, al
        let l2_code = [0x8a, 0x04, 0x25, 0x00, 0x00, 0x20, 0x00, 0xe6, 0xe9];
        let Some(mut m) = svm_machine(&l2_code)? else {
            return Ok(());
        };
        prepare(&mut m)?;
        let write = |m: &mut Machine, at: u64, value: u64| {
            m.dev.ram_write(at, &value.to_le_bytes())
        };
        // All of the first gigabyte where it is, but the page at 2 MiB, whose
        // entry the test moves.
        write(&mut m, NPT, NPT_PDPT | TABLE)?;
        write(&mut m, NPT_PDPT, NPT_PD | TABLE)?;
        for i in 0..512 {
            write(&mut m, NPT_PD + i * 8, (i << 21) | LARGE | TABLE)?;
        }
        write(&mut m, NPT_PD + 8, NPT_PT | TABLE)?;
        write(&mut m, NPT_PT, BEFORE | TABLE)?;
        write(&mut m, BEFORE, 0x42)?;
        write(&mut m, AFTER, 0x43)?;
        write(&mut m, SVM_VMCB12_GPA + 0x90, 1)?; // NP_ENABLE
        write(&mut m, SVM_VMCB12_GPA + 0xb0, NPT)?; // N_CR3
        let before = m.checkpoint()?;

        write(&mut m, NPT_PT, AFTER | TABLE)?;
        let exit = m.vcpu.run()?;
        assert!(matches!(exit, VcpuExit::IoOut(0xe9, data) if data == [0x43]));

        m.rewind_local(before)?;
        let exit = m.vcpu.run()?;
        let VcpuExit::IoOut(0xe9, data) = exit else {
            panic!("the inner guest did not write its byte: {exit:?}");
        };
        assert_eq!(data, [0x42], "the inner guest read through the old tables");
        Ok(())
    }

    #[test]
    fn nested_svm_rewind_in_guest_mode_restores_npt_vmcb_msrpm_and_l2_dirty_writes() {
        const NPT: u64 = 0x22000;
        const NPT_PDPT: u64 = 0x23000;
        const NPT_PD: u64 = 0x24000;
        const NPT_PT: u64 = 0x25000;
        const MSRPM: u64 = 0x26000; // 2 pages (8 KiB)
        const BEFORE: u64 = 0x40000;
        const AFTER: u64 = 0x41000;
        const L2_WRITE_PAGE: u64 = 0x42000; // mapped at L2 GPA 0x201000
        const TABLE: u64 = 0x7;
        const LARGE: u64 = 0x80;
        const INTERCEPT_MSR_PROT: u32 = 1 << 28;
        const SVM_EXIT_MSR: u64 = 0x7c;

        // L2 code:
        //   mov byte [0x201000], 0x77
        //   out 0xe9, 0x01
        //   mov al, [0x200000]
        //   out 0xe9, al
        //   mov ecx, 0xc0000081 (MSR_STAR, passed through by L0 KVM)
        //   rdmsr                       <-- MUST VMEXIT (SVM_EXIT_MSR) to L1 via MSRPM!
        //   mov al, 0xaa; out 0xe9, al  <-- only reached if merged MSRPM02 was stale (0x00)!
        //   vmmcall
        let l2_code: [u8; 35] = [
            0xc6, 0x04, 0x25, 0x00, 0x10, 0x20, 0x00, 0x77, // mov byte [0x201000], 0x77
            0xb0, 0x01, 0xe6, 0xe9,                         // out 0xe9, 0x01
            0x8a, 0x04, 0x25, 0x00, 0x00, 0x20, 0x00,       // mov al, [0x200000]
            0xe6, 0xe9,                                     // out 0xe9, al
            0xb9, 0x81, 0x00, 0x00, 0xc0,                   // mov ecx, 0xc0000081 (MSR_STAR)
            0x0f, 0x32,                                     // rdmsr
            0xb0, 0xaa, 0xe6, 0xe9,                         // out 0xe9, 0xaa (BUG if reached!)
            0x0f, 0x01, 0xd9,                               // vmmcall
        ];
        let Some(mut m) = svm_machine(&l2_code).unwrap() else {
            return;
        };
        let write_u64 = |m: &mut Machine, at: u64, value: u64| {
            m.dev.ram_write(at, &value.to_le_bytes()).unwrap();
        };
        let write_u32 = |m: &mut Machine, at: u64, value: u32| {
            m.dev.ram_write(at, &value.to_le_bytes()).unwrap();
        };
        let read_u64 = |m: &Machine, at: u64| -> u64 {
            let mut raw = [0u8; 8];
            m.dev.ram_read(at, &mut raw).unwrap();
            u64::from_le_bytes(raw)
        };
        write_u64(&mut m, NPT, NPT_PDPT | TABLE);
        write_u64(&mut m, NPT_PDPT, NPT_PD | TABLE);
        for i in 0..512 {
            write_u64(&mut m, NPT_PD + i * 8, (i << 21) | LARGE | TABLE);
        }
        write_u64(&mut m, NPT_PD + 8, NPT_PT | TABLE);
        write_u64(&mut m, NPT_PT, BEFORE | TABLE);
        write_u64(&mut m, NPT_PT + 8, L2_WRITE_PAGE | TABLE);
        m.dev.ram_write(BEFORE, &[0x42]).unwrap();
        m.dev.ram_write(AFTER, &[0x43]).unwrap();
        m.dev.ram_write(MSRPM, &[0xff; 8192]).unwrap();
        write_u32(&mut m, SVM_VMCB12_GPA + 0x00c, INTERCEPT_MSR_PROT);
        write_u32(&mut m, SVM_VMCB12_GPA + 0x010, 0b11); // INTERCEPT_VMRUN | INTERCEPT_VMMCALL
        write_u64(&mut m, SVM_VMCB12_GPA + 0x048, MSRPM); // msrpm_base_pa
        write_u64(&mut m, SVM_VMCB12_GPA + 0x090, 1); // NP_ENABLE
        write_u64(&mut m, SVM_VMCB12_GPA + 0x0b0, NPT); // N_CR3

        // Capture root checkpoint, run a no-op rewind to clear/write-protect cold pages.
        let cp_root = m.checkpoint().unwrap();
        m.checkpoints.guest_ran_since_sync = true;
        m.rewind_local(cp_root).unwrap();

        // Enter L2: L2 writes 0x77 to L2_WRITE_PAGE (through NPT) and exits on out 0xe9, 0x01.
        m.checkpoints.guest_ran_since_sync = true;
        let exit1 = m.vcpu.run().unwrap();
        assert!(matches!(exit1, VcpuExit::IoOut(0xe9, data) if data == [0x01]));
        let mut b = [0u8; 1];
        m.dev.ram_read(L2_WRITE_PAGE, &mut b).unwrap();
        assert_eq!(b[0], 0x77, "L2 write reached L2_WRITE_PAGE");

        // Capture checkpoint WHILE LIVE IN GUEST_MODE, along with exact VMCB12 bytes.
        let mut expected_vmcb12 = vec![0u8; 4096];
        m.dev.ram_read(SVM_VMCB12_GPA, &mut expected_vmcb12).unwrap();
        let cp_l2 = m.checkpoint().unwrap();

        // Continue L2 to completion: rdmsr of L0-passthrough MSR_STAR must VMEXIT
        // to L1 (0xee) with SVM_EXIT_MSR because L1's MSRPM has all bits set.
        m.checkpoints.guest_ran_since_sync = true;
        let exit2 = m.vcpu.run().unwrap();
        assert!(matches!(exit2, VcpuExit::IoOut(0xe9, data) if data == [0x42]));
        let exit3 = m.vcpu.run().unwrap();
        assert!(
            matches!(exit3, VcpuExit::IoOut(0xe9, data) if data == [0xee]),
            "baseline rdmsr MSR_STAR should VMEXIT to L1 (0xee), got {exit3:?}"
        );
        assert_eq!(
            read_u64(&m, SVM_VMCB12_GPA + 0x70),
            SVM_EXIT_MSR,
            "baseline VMEXIT reason should be SVM_EXIT_MSR"
        );

        // Simulate L1 freeing/zeroing/reusing NPT_PT, VMCB12, MSRPM, BEFORE, and
        // overwriting L2_WRITE_PAGE so rewinding to cp_l2 must restore 0x77 from
        // the checkpoint itself.
        m.dev.ram_write(NPT_PT, &[0u8; 4096]).unwrap();
        m.dev.ram_write(SVM_VMCB12_GPA, &[0u8; 4096]).unwrap();
        m.dev.ram_write(MSRPM, &[0u8; 8192]).unwrap();
        m.dev.ram_write(BEFORE, &[0x43]).unwrap();
        m.dev.ram_write(L2_WRITE_PAGE, &[0x99]).unwrap();

        // Now rewind in-place from non-nested post-exit state back to LIVE GUEST_MODE `cp_l2`!
        m.checkpoints.guest_ran_since_sync = true;
        m.rewind_local(cp_l2).unwrap();

        // Verify both L2_WRITE_PAGE (0x99 -> 0x77) and the full VMCB12 page were
        // restored before the next VMEXIT can touch VMCB12.
        m.dev.ram_read(L2_WRITE_PAGE, &mut b).unwrap();
        assert_eq!(
            b[0], 0x77,
            "L2_WRITE_PAGE must be restored from 0x99 back to 0x77 at cp_l2"
        );
        let mut restored_vmcb12 = vec![0u8; 4096];
        m.dev.ram_read(SVM_VMCB12_GPA, &mut restored_vmcb12).unwrap();
        assert_eq!(
            restored_vmcb12, expected_vmcb12,
            "VMCB12 page must match cp_l2 snapshot immediately after rewind"
        );

        // Run L2 from cp_l2: must read 0x42 via NPT, AND rdmsr MSR_STAR must
        // VMEXIT to L1 (0xee with SVM_EXIT_MSR, NOT 0xaa from a stale zero MSRPM02)!
        m.checkpoints.guest_ran_since_sync = true;
        let r2 = m.vcpu.run().unwrap();
        assert!(
            matches!(r2, VcpuExit::IoOut(0xe9, data) if data == [0x42]),
            "expected L2 to read 0x42 via restored NPT after live GUEST_MODE rewind, got {r2:?}"
        );
        let r3 = m.vcpu.run().unwrap();
        assert!(
            matches!(r3, VcpuExit::IoOut(0xe9, data) if data == [0xee]),
            "BUG: rdmsr MSR_STAR did NOT VMEXIT to L1 (stale merged MSRPM02!), got {r3:?}"
        );
        assert_eq!(
            read_u64(&m, SVM_VMCB12_GPA + 0x70),
            SVM_EXIT_MSR,
            "post-rewind VMEXIT reason should be SVM_EXIT_MSR"
        );

        // Rewind to cp_root (0x00), then revisit cp_l2 from cp_root to prove
        // cp_l2 itself saved the L2 NPT write.
        m.checkpoints.guest_ran_since_sync = true;
        m.rewind_local(cp_root).unwrap();
        m.dev.ram_read(L2_WRITE_PAGE, &mut b).unwrap();
        assert_eq!(b[0], 0x00, "L2_WRITE_PAGE must revert to 0x00 at cp_root");

        m.checkpoints.guest_ran_since_sync = true;
        m.rewind_local(cp_l2).unwrap();
        m.dev.ram_read(L2_WRITE_PAGE, &mut b).unwrap();
        assert_eq!(
            b[0], 0x77,
            "L2_WRITE_PAGE must restore to 0x77 when revisiting cp_l2 from cp_root"
        );
    }

    /// Rewinding or restoring an AMD SVM VM in place back to a checkpoint where
    /// `vmcb12->control.clean` has `VMCB_DT`/`VMCB_SEG`/`VMCB_DR` set must
    /// invalidate KVM's `svm->nested.last_vmcb12_gpa` and `vmcb02` cache.
    /// Otherwise, if a later branch executed `VMRUN` on the same `vmcb12` GPA
    /// with different `IDTR`/`GDTR`/`SS`/`DR7` (such as Linux `reboot=t`
    /// zeroing `IDTR`), the first `VMRUN` after rewind skips reloading those
    /// clean-marked fields from `vmcb12`, runs L2 with stale `vmcb02` state,
    /// and stamps the corrupted fields back into `vmcb12` on exit.
    #[test]
    fn nested_svm_rewind_invalidates_vmcb02_clean_cache() {
        const OUT_GPA: u64 = 0x45000;
        const VMCB_CLEAN_DT: u32 = 1 << 7;
        const VMCB_CLEAN_SEG: u32 = 1 << 8;
        const VMCB_CLEAN_DR: u32 = 1 << 6;
        const CLEAN_MASK: u32 = VMCB_CLEAN_DT | VMCB_CLEAN_SEG | VMCB_CLEAN_DR;

        const CKPT_GDT_LIMIT: u16 = 0x7f;
        const CKPT_GDT_BASE: u64 = 0x0001_5000;
        const CKPT_IDT_LIMIT: u16 = 0x1ff;
        const CKPT_IDT_BASE: u64 = 0x0001_6000;
        const CKPT_SS_SEL: u16 = 0x10;
        const CKPT_DR7: u64 = 0x0400;

        const LATER_GDT_LIMIT: u16 = 0x3f;
        const LATER_GDT_BASE: u64 = 0x0002_5000;
        const LATER_IDT_LIMIT: u16 = 0;
        const LATER_IDT_BASE: u64 = 0;
        const LATER_SS_SEL: u16 = 0;
        const LATER_DR7: u64 = 0x0402;

        // L2 reads its live IDTR, GDTR, SS, and DR7 into OUT_GPA and exits via VMMCALL.
        let l2_code: [u8; 29] = [
            0xbf, 0x00, 0x50, 0x04, 0x00, // mov edi, 0x45000
            0x0f, 0x01, 0x0f, // sidt [rdi]
            0x0f, 0x01, 0x47, 0x10, // sgdt [rdi + 0x10]
            0x66, 0x8c, 0xd0, // mov ax, ss
            0x66, 0x89, 0x47, 0x20, // mov [rdi + 0x20], ax
            0x0f, 0x21, 0xf8, // mov rax, dr7
            0x48, 0x89, 0x47, 0x28, // mov [rdi + 0x28], rax
            0x0f, 0x01, 0xd9, // vmmcall
        ];
        let Some(mut m) = svm_machine(&l2_code).unwrap() else {
            return;
        };

        let write_vmcb_fields = |m: &mut Machine,
                                 clean: u32,
                                 gdt_lim: u16,
                                 gdt_base: u64,
                                 idt_lim: u16,
                                 idt_base: u64,
                                 ss_sel: u16,
                                 ss_attrib: u16,
                                 ss_limit: u32,
                                 dr7: u64| {
            m.dev
                .ram_write(SVM_VMCB12_GPA + 0x010, &0b11u32.to_le_bytes())
                .unwrap(); // INTERCEPT_VMRUN | INTERCEPT_VMMCALL
            m.dev
                .ram_write(SVM_VMCB12_GPA + 0x0c0, &clean.to_le_bytes())
                .unwrap();
            // SS (0x420)
            m.dev
                .ram_write(SVM_VMCB12_GPA + 0x420, &ss_sel.to_le_bytes())
                .unwrap();
            m.dev
                .ram_write(SVM_VMCB12_GPA + 0x422, &ss_attrib.to_le_bytes())
                .unwrap();
            m.dev
                .ram_write(SVM_VMCB12_GPA + 0x424, &ss_limit.to_le_bytes())
                .unwrap();
            // GDTR (0x460)
            m.dev
                .ram_write(SVM_VMCB12_GPA + 0x464, &u32::from(gdt_lim).to_le_bytes())
                .unwrap();
            m.dev
                .ram_write(SVM_VMCB12_GPA + 0x468, &gdt_base.to_le_bytes())
                .unwrap();
            // IDTR (0x480)
            m.dev
                .ram_write(SVM_VMCB12_GPA + 0x484, &u32::from(idt_lim).to_le_bytes())
                .unwrap();
            m.dev
                .ram_write(SVM_VMCB12_GPA + 0x488, &idt_base.to_le_bytes())
                .unwrap();
            // DR7 (0x560) and RIP (0x578)
            m.dev
                .ram_write(SVM_VMCB12_GPA + 0x560, &dr7.to_le_bytes())
                .unwrap();
            m.dev
                .ram_write(SVM_VMCB12_GPA + 0x578, &SVM_L2_CODE_GPA.to_le_bytes())
                .unwrap();
        };

        let read_observed = |m: &Machine| -> (u16, u64, u16, u64, u16, u64) {
            let mut buf = [0u8; 48];
            m.dev.ram_read(OUT_GPA, &mut buf).unwrap();
            let idt_lim = u16::from_le_bytes(buf[0..2].try_into().unwrap());
            let idt_base = u64::from_le_bytes(buf[2..10].try_into().unwrap());
            let gdt_lim = u16::from_le_bytes(buf[16..18].try_into().unwrap());
            let gdt_base = u64::from_le_bytes(buf[18..26].try_into().unwrap());
            let ss_sel = u16::from_le_bytes(buf[32..34].try_into().unwrap());
            let dr7 = u64::from_le_bytes(buf[40..48].try_into().unwrap());
            (idt_lim, idt_base, gdt_lim, gdt_base, ss_sel, dr7)
        };

        // Prime vmcb12 with checkpointed L2 state and clean bits set (just like
        // Linux KVM running L2 after initial VMRUN). Capture a full keyframe so
        // we can test both `rewind()` and `restore_in_place()`.
        write_vmcb_fields(
            &mut m,
            CLEAN_MASK,
            CKPT_GDT_LIMIT,
            CKPT_GDT_BASE,
            CKPT_IDT_LIMIT,
            CKPT_IDT_BASE,
            CKPT_SS_SEL,
            0x0c93,
            0xffff_ffff,
            CKPT_DR7,
        );
        let cfg = m.config().clone();
        let mut pages = PagesInMemory::default();
        let kf = m.keyframe(&mut pages, None).unwrap();
        drop(m);

        let mut m =
            Machine::restore(&cfg, std::slice::from_ref(&kf), &pages, &[], DirtyLog::On).unwrap();
        let cp = m.checkpoint().unwrap();

        let poison_vmcb02 = |m: &mut Machine| {
            // Simulate a later branch running L2 on the SAME `SVM_VMCB12_GPA`
            // with `clean = 0` and zeroed IDTR (`reboot=t`) + mutated GDTR/SS/DR7.
            write_vmcb_fields(
                m,
                0,
                LATER_GDT_LIMIT,
                LATER_GDT_BASE,
                LATER_IDT_LIMIT,
                LATER_IDT_BASE,
                LATER_SS_SEL,
                0,
                0,
                LATER_DR7,
            );
            m.dev.ram_write(OUT_GPA, &[0u8; 48]).unwrap();
            let exit = m.vcpu.run().unwrap();
            assert!(
                matches!(exit, VcpuExit::IoOut(0xe9, data) if data == [0xee]),
                "poison branch should VMMCALL back to L1 (0xee), got {exit:?}"
            );
            assert_eq!(
                read_observed(m),
                (
                    LATER_IDT_LIMIT,
                    LATER_IDT_BASE,
                    LATER_GDT_LIMIT,
                    LATER_GDT_BASE,
                    LATER_SS_SEL,
                    LATER_DR7,
                )
            );
        };

        let assert_restored_state = |m: &mut Machine, mode: &str| {
            m.dev.ram_write(OUT_GPA, &[0u8; 48]).unwrap();
            let exit = m.vcpu.run().unwrap();
            assert!(
                matches!(exit, VcpuExit::IoOut(0xe9, data) if data == [0xee]),
                "{mode}: L2 should VMMCALL back to L1 (0xee), got {exit:?}"
            );
            assert_eq!(
                read_observed(m),
                (
                    CKPT_IDT_LIMIT,
                    CKPT_IDT_BASE,
                    CKPT_GDT_LIMIT,
                    CKPT_GDT_BASE,
                    CKPT_SS_SEL,
                    CKPT_DR7,
                ),
                "{mode}: L2 observed stale vmcb02 state from prior branch"
            );
            // Also confirm VMEXIT did not stamp stale IDTR back into vmcb12.
            let mut idtr_raw = [0u8; 12];
            m.dev.ram_read(SVM_VMCB12_GPA + 0x484, &mut idtr_raw).unwrap();
            assert_eq!(
                u32::from_le_bytes(idtr_raw[0..4].try_into().unwrap()),
                u32::from(CKPT_IDT_LIMIT),
                "{mode}: vmcb12 IDTR.limit was overwritten on VMEXIT"
            );
            assert_eq!(
                u64::from_le_bytes(idtr_raw[4..12].try_into().unwrap()),
                CKPT_IDT_BASE,
                "{mode}: vmcb12 IDTR.base was overwritten on VMEXIT"
            );
        };

        // 1. In-place checkpoint rewind must invalidate `last_vmcb12_gpa` / `vmcb02`.
        poison_vmcb02(&mut m);
        m.rewind(cp, &pages).unwrap();
        assert_restored_state(&mut m, "rewind");

        // 2. In-place keyframe restore must also invalidate `last_vmcb12_gpa` / `vmcb02`.
        m.rewind(cp, &pages).unwrap();
        poison_vmcb02(&mut m);
        m.restore_in_place(&[&kf], &pages, &[]).unwrap();
        assert_restored_state(&mut m, "restore_in_place");
    }

    /// Fault-injection test for Finding #2: if KVM silently leaves `EFER.SVME`
    /// cleared after the reset pass (e.g., `svm_allocate_nested()` allocation
    /// failure inside `svm_set_efer()`, whose return code `__set_sregs_common`
    /// ignores), `apply_state_with_shared` must fail closed instead of resuming
    /// L1 with virtualization disabled. On recoverable failure, rollback leaves
    /// the machine usable; on double failure (rollback also fails), both
    /// `rewind` and `restore_in_place` must poison the machine fail-closed.
    #[test]
    fn nested_svm_svme_re_enable_failure_rolls_back_and_poisons_on_double_failure() {
        // out 0xe9, 0x42; vmmcall
        let l2_code: [u8; 7] = [0xb0, 0x42, 0xe6, 0xe9, 0x0f, 0x01, 0xd9];
        let Some(mut m) = svm_machine(&l2_code).unwrap() else {
            return;
        };
        let cfg = m.config().clone();
        let mut pages = PagesInMemory::default();
        let kf = m.keyframe(&mut pages, None).unwrap();
        drop(m);

        // 1. Recoverable single failure on `rewind` and `restore_in_place`:
        //    returns an EFER.SVME error, rolls back cleanly, and keeps the VM usable.
        let mut m =
            Machine::restore(&cfg, std::slice::from_ref(&kf), &pages, &[], DirtyLog::On).unwrap();
        let cp = m.checkpoint().unwrap();

        {
            let _guard = snapshot::SvmeReEnableFailGuard::arm(0b01);
            let err = m.rewind(cp, &pages).unwrap_err();
            assert!(
                err.to_string().contains("EFER.SVME"),
                "expected EFER.SVME error on rewind, got: {err:#}"
            );
        }
        assert!(
            m.check_not_poisoned().is_ok(),
            "recoverable rewind rollback must not poison machine"
        );

        {
            let _guard = snapshot::SvmeReEnableFailGuard::arm(0b01);
            let err = m.restore_in_place(&[&kf], &pages, &[]).unwrap_err();
            assert!(
                err.to_string().contains("EFER.SVME"),
                "expected EFER.SVME error on restore_in_place, got: {err:#}"
            );
        }
        assert!(
            m.check_not_poisoned().is_ok(),
            "recoverable restore_in_place rollback must not poison machine"
        );
        // Confirm the live VM still enters L2 cleanly after both rejected restores.
        let exit = m.vcpu.run().unwrap();
        assert!(matches!(exit, VcpuExit::IoOut(0xe9, data) if data == [0x42]));

        // 2. Unrecoverable double failure on `restore_in_place`: target AND rollback
        //    both fail SVME re-enable -> must poison fail-closed.
        {
            let _guard = snapshot::SvmeReEnableFailGuard::arm(0b11);
            let err = m.restore_in_place(&[&kf], &pages, &[]).unwrap_err();
            assert!(
                format!("{err:#}").contains(checkpoint::REWIND_ROLLBACK_FAILED_MARKER),
                "double failure in restore_in_place must mark rollback failed: {err:#}"
            );
        }
        let poisoned_err = m.restore_in_place(&[&kf], &pages, &[]).unwrap_err();
        assert!(
            poisoned_err.to_string().contains("poisoned"),
            "poisoned machine must refuse subsequent restore_in_place: {poisoned_err:#}"
        );
        drop(m);

        // 3. Unrecoverable double failure on `rewind`: target AND rollback both
        //    fail SVME re-enable -> must poison fail-closed.
        let mut m =
            Machine::restore(&cfg, std::slice::from_ref(&kf), &pages, &[], DirtyLog::On).unwrap();
        let cp = m.checkpoint().unwrap();
        {
            let _guard = snapshot::SvmeReEnableFailGuard::arm(0b11);
            let err = m.rewind(cp, &pages).unwrap_err();
            assert!(
                format!("{err:#}").contains(checkpoint::REWIND_ROLLBACK_FAILED_MARKER),
                "double failure in rewind must mark rollback failed: {err:#}"
            );
        }
        let poisoned_err = m.rewind(cp, &pages).unwrap_err();
        assert!(
            poisoned_err.to_string().contains("poisoned"),
            "poisoned machine must refuse subsequent rewind: {poisoned_err:#}"
        );
    }

    /// An inner guest that exits at each `PAUSE` does so also where the host
    /// takes the CPU from it: another thread here wants the same one.
    #[test]
    fn nested_svm_every_pause_exits_on_a_busy_host() {
        const PAUSES: u32 = 20_000;
        const INTERCEPT_PAUSE: u32 = 1 << 23;
        // mov ecx, PAUSES; again: pause; dec ecx; jnz again; vmmcall
        let mut l2_code = vec![0xb9];
        l2_code.extend(PAUSES.to_le_bytes());
        l2_code.extend([0xf3, 0x90, 0xff, 0xc9, 0x75, 0xfa, 0x0f, 0x01, 0xd9]);
        let Some(mut m) = svm_machine(&l2_code).unwrap() else {
            return;
        };
        if shadow::host_is_a_kvm_vm() {
            // Not a requirement that can go missing either: see design.md.
            eprintln!("skipped: the KVM below this host may lose exits of its own accord");
            return;
        }
        // mov eax, SVM_VMCB12_GPA; xor ebx, ebx
        // enter: vmrun; cmp dword [rax + EXITCODE], PAUSE; jne done
        //        inc ebx; add qword [rax + RIP], 2; jmp enter
        // done: mov eax, ebx; out 0xe9, eax
        let mut l1_code = vec![0xb8];
        l1_code.extend(u32::try_from(SVM_VMCB12_GPA).unwrap().to_le_bytes());
        l1_code.extend([0x31, 0xdb]);
        l1_code.extend([0x0f, 0x01, 0xd8, 0x83, 0x78, 0x70, 0x77, 0x75, 0x0c]);
        l1_code.extend([0xff, 0xc3, 0x48, 0x83, 0x80, 0x78, 0x05, 0x00, 0x00, 0x02, 0xeb, 0xeb]);
        l1_code.extend([0x89, 0xd8, 0xe7, 0xe9]);
        m.dev.ram_write(SVM_L1_CODE_GPA, &l1_code).unwrap();
        m.dev
            .ram_write(SVM_VMCB12_GPA + 0x00c, &INTERCEPT_PAUSE.to_le_bytes())
            .unwrap();
        // VMMCALL, which KVM would otherwise take for a hypercall of its own.
        m.dev
            .ram_write(SVM_VMCB12_GPA + 0x010, &0b11u32.to_le_bytes())
            .unwrap();

        // This thread's, so other tests keep their CPUs.
        let one = affinity::allowed_cpus()[0];
        assert!(affinity::pin_current_thread(one));
        let done = std::sync::atomic::AtomicBool::new(false);
        let exits = std::thread::scope(|scope| {
            // Which a new thread inherits.
            scope.spawn(|| {
                while !done.load(std::sync::atomic::Ordering::Relaxed) {
                    std::hint::spin_loop();
                }
            });
            let exits = match m.vcpu.run() {
                Ok(VcpuExit::IoOut(0xe9, data)) => Ok(data.try_into().map(u32::from_le_bytes)),
                other => Err(format!("{other:?}")),
            };
            done.store(true, std::sync::atomic::Ordering::Relaxed);
            exits
        });
        let exits = exits.expect("the node counts to its end").unwrap();
        assert_eq!(exits, PAUSES);
    }

    /// A guest that loads segments whose attributes KVM_GET_SREGS changes
    /// as it reads them, then a restore to where it is: the machine must hold
    /// the state it held, those attributes included.
    #[test]
    fn nested_svm_restore_in_guest_mode_keeps_segment_attributes() {
        const L2_GDT_GPA: u64 = 0x39000;
        const TSS: u16 = 0x18;
        const SMALL_LIMIT_WITH_G: u16 = 0x28;
        // The boot GDT's entries, with a 64-bit TSS that no LTR has marked
        // busy, and data with G set and a limit that does not need it.
        let mut gdt = [0u64; 6];
        gdt[..3].copy_from_slice(&cpu::GDT_ENTRIES[..3]);
        gdt[usize::from(TSS / 8)] = 0x0000_8900_0000_0067;
        gdt[usize::from(SMALL_LIMIT_WITH_G / 8)] = 0x00c0_9200_0000_0000;

        // lgdt [rel pointer]; mov ax, TSS; ltr ax;
        // mov ax, SMALL_LIMIT_WITH_G; mov fs, ax; xor eax, eax; mov gs, ax;
        // out 0xe9, 0x42; hlt; pointer: limit, base
        let mut l2_code = vec![0x0f, 0x01, 0x15, 0, 0, 0, 0];
        l2_code.extend([0x66, 0xb8]);
        l2_code.extend(TSS.to_le_bytes());
        l2_code.extend([0x0f, 0x00, 0xd8]);
        l2_code.extend([0x66, 0xb8]);
        l2_code.extend(SMALL_LIMIT_WITH_G.to_le_bytes());
        l2_code.extend([0x8e, 0xe0, 0x31, 0xc0, 0x8e, 0xe8]);
        l2_code.extend([0xb0, 0x42, 0xe6, 0xe9, 0xf4]);
        let pointer = u32::try_from(l2_code.len() - 7).unwrap();
        l2_code[3..7].copy_from_slice(&pointer.to_le_bytes());
        l2_code.extend(u16::try_from(size_of_val(&gdt) - 1).unwrap().to_le_bytes());
        l2_code.extend(L2_GDT_GPA.to_le_bytes());

        let Some(mut m) = svm_machine(&l2_code).unwrap() else {
            return;
        };
        for (i, entry) in gdt.iter().enumerate() {
            m.dev
                .ram_write(L2_GDT_GPA + i as u64 * 8, &entry.to_le_bytes())
                .unwrap();
        }
        let exit = m.vcpu.run().unwrap();
        assert!(matches!(exit, VcpuExit::IoOut(0xe9, data) if data == [0x42]));

        let captured = |m: &Machine| {
            let mut keyframe = snapshot::Keyframe::default();
            (keyframe.cpu, keyframe.irqchips, keyframe.devices) = m.state().unwrap();
            keyframe
        };
        let here = m.checkpoint().unwrap();
        let before = captured(&m);
        m.rewind_local(here).unwrap();
        let after = captured(&m);

        // The guest is in L2, where KVM's save area has its TR available, FS
        // not accessed and with G set, and GS null, as sregs do not show them.
        const SAVE_AREA: usize = X86_NESTED_STATE_HDR_LEN + 0x400;
        let attributes = |k: &snapshot::Keyframe, segment: usize| {
            let nested = k.nested_state().unwrap();
            assert_eq!(nested.len(), X86_NESTED_STATE_VMCS12_LEN);
            let at = SAVE_AREA + segment + 2;
            u16::from_le_bytes([nested[at], nested[at + 1]])
        };
        for k in [&before, &after] {
            assert_eq!(attributes(k, 0x90), 0x89, "TR");
        }
        for segment in [0x40, 0x50, 0x70] {
            assert_eq!(attributes(&before, segment), attributes(&after, segment));
        }
        assert_eq!(before.state_differences(&after).unwrap(), []);

        // The comparison sees a TR that a restore marked busy.
        let mut busy = after.nested_state().unwrap().to_vec();
        busy[SAVE_AREA + 0x92] = 0x8b;
        let mut marked = after;
        marked.set_nested_state(Some(busy));
        let names: Vec<String> = before
            .state_differences(&marked)
            .unwrap()
            .into_iter()
            .map(|d| d.name)
            .collect();
        assert_eq!(names, ["nested KVM state"]);
    }

    #[test]
    fn fixed_preemption_rejects_instruction_time() {
        // A hardware instruction count cannot identify conditional branch
        // successors. Reject the configuration before opening KVM.
        let mut cfg = config(CpuModel::V3Compat);
        cfg.clock = ClockSource::Branches(CounterEvent::Instructions);
        cfg.preemption = Preemption::FixedV1;
        assert!(preempt::validate(&cfg).is_err());
    }

    #[test]
    fn a_guest_watchpoint_defers_recording_a_preemption() -> Result<()> {
        // A watchpoint at a step's start defers preemption for that step.
        // Host signals must not alter the decision before the next exit.
        let Ok(kvm) = kvm::open() else {
            eprintln!("skipped: /dev/kvm does not open");
            return Ok(());
        };
        let mut cfg = config(cpu::default_model(&kvm)?);
        cfg.clock = ClockSource::Branches(CounterEvent::AmdRetiredConditionalBranches);
        cfg.preemption = Preemption::FixedV1;
        let mut m = Machine::create(&cfg, DirtyLog::Off)?;
        const DR7_LOCAL_WRITE: u64 = 1 | (1 << 16);
        let mut debug = m.vcpu.get_debug_regs()?;
        debug.db[0] = BOOT_STACK;
        debug.dr7 |= DR7_LOCAL_WRITE;
        m.vcpu.set_debug_regs(&debug)?;
        assert!(!m.can_preempt_step()?);
        assert_eq!(m.vcpu.get_debug_regs()?.dr7, debug.dr7);

        // Check again after the next exit, when DR7 is free.
        debug.dr7 &= !DR7_LOCAL_WRITE;
        m.vcpu.set_debug_regs(&debug)?;
        assert!(!m.can_preempt_step()?);
        m.reset_preemption()?;
        assert!(m.can_preempt_step()?);
        Ok(())
    }

    /// The pages of a machine no keyframe restored: none, so a read of
    /// one is a failure of the test.
    struct NoPages;

    impl snapshot::Pages for NoPages {
        fn put_all(&mut self, _pages: &[&[u8]]) -> Result<Vec<[u8; 32]>> {
            bail!("the test stores no pages")
        }
        fn get(&self, _hash: &[u8; 32], _out: &mut [u8]) -> Result<()> {
            bail!("the test reads no pages")
        }
    }

    /// A keyframe's pages kept in memory, each under a hash that is its
    /// place in the order the pages were put, counted from 1 so that no
    /// page's hash is the zero page's.
    #[derive(Default)]
    struct PagesInMemory(Vec<Vec<u8>>);

    /// The bytes of a hash that hold a page's place.
    const PLACE_BYTES: usize = 8;

    impl snapshot::Pages for PagesInMemory {
        fn put_all(&mut self, pages: &[&[u8]]) -> Result<Vec<[u8; 32]>> {
            let mut hashes = Vec::new();
            for page in pages {
                if page.iter().all(|&byte| byte == 0) {
                    hashes.push(snapshot::ZERO_PAGE);
                    continue;
                }
                self.0.push(page.to_vec());
                let mut hash = snapshot::ZERO_PAGE;
                hash[..PLACE_BYTES].copy_from_slice(&(self.0.len() as u64).to_le_bytes());
                hashes.push(hash);
            }
            Ok(hashes)
        }
        fn get(&self, hash: &[u8; 32], out: &mut [u8]) -> Result<()> {
            let mut place = [0u8; PLACE_BYTES];
            place.copy_from_slice(&hash[..PLACE_BYTES]);
            let place = u64::from_le_bytes(place) as usize;
            out.copy_from_slice(&self.0[place - 1]);
            Ok(())
        }
    }

    /// The step at which the idle guest disarms the timer, and the step
    /// of its first idle exit.
    const TIMER_STEP: u64 = 1;
    const IDLE_STEP: u64 = 2;

    /// A machine about to run a guest that goes idle for good: real-mode
    /// code that disarms the timer once, an exit that leaves the guest
    /// runnable, and then writes the idle port in a loop, with no timer
    /// armed and nothing to wake the guest.
    fn idle_guest(config: &Config) -> Machine {
        // Where the guest's code is, a page the real-mode vCPU reaches
        // with a code segment based at 0.
        const CODE_AT: u64 = 0x1000;
        // The reserved flag, the only one set, which KVM wants set.
        const RFLAGS_RESERVED: u64 = 0x2;

        let mut m = Machine::create(config, DirtyLog::On).expect("creating idle guest machine");

        // mov dx, PORT_TIMER; out dx, al, which writes the 0 the vCPU
        // starts with in al and so disarms the timer; mov dx, PORT_IDLE;
        // out dx, al; jmp back to the second out.
        let [timer_low, timer_high] = pv::PORT_TIMER.to_le_bytes();
        let [idle_low, idle_high] = pv::PORT_IDLE.to_le_bytes();
        let code = [
            0xba, timer_low, timer_high, 0xee, 0xba, idle_low, idle_high, 0xee, 0xeb, 0xfd,
        ];
        m.dev
            .ram
            .write(CODE_AT, &code)
            .expect("writing idle guest code");
        let mut sregs = m.vcpu.get_sregs().expect("reading sregs");
        sregs.cs.base = 0;
        sregs.cs.selector = 0;
        m.vcpu.set_sregs(&sregs).expect("writing sregs");
        let regs = kvm_bindings::kvm_regs {
            rip: CODE_AT,
            rflags: RFLAGS_RESERVED,
            ..Default::default()
        };
        m.vcpu.set_regs(&regs).expect("writing regs");
        m
    }

    /// A machine paused right after an idle exit with no timer armed and
    /// then rewound to a checkpoint from before the exit runs on from the
    /// checkpoint: the idle exit belongs to a step the rewind undid, so
    /// the machine must not stop as stalled before the guest runs again.
    /// The machine takes a checkpoint after the idle guest's timer step,
    /// runs to the end of the next step, the first idle exit, and is
    /// rewound to the checkpoint. A second run to that step must pause
    /// there again. Needs /dev/kvm; without one the test says so and
    /// passes.
    #[test]
    fn a_rewind_forgets_the_idle_exit_of_a_step_after_the_checkpoint() {
        let Ok(kvm) = kvm::open() else {
            eprintln!("skipped: /dev/kvm does not open");
            return;
        };
        let config = config(cpu::default_model(&kvm).unwrap());
        let mut m = idle_guest(&config);

        assert_eq!(
            m.run(Some(TIMER_STEP), &mut Ignore).unwrap(),
            Outcome::Paused
        );
        let before_idle = m.checkpoint().unwrap();
        let first = m.run(Some(IDLE_STEP), &mut Ignore).unwrap();
        assert_eq!(first, Outcome::Paused);
        assert_eq!(m.step(), IDLE_STEP);

        m.rewind(before_idle, &NoPages).unwrap();
        assert_eq!(m.step(), TIMER_STEP);
        let again = m.run(Some(IDLE_STEP), &mut Ignore).unwrap();
        assert_eq!(again, Outcome::Paused, "at step {}", m.step());
        assert_eq!(m.step(), IDLE_STEP);
    }

    /// A machine paused right after an idle exit with no timer armed and
    /// then put at an earlier keyframe in place runs on from the
    /// keyframe, as a machine newly restored from that keyframe does. The
    /// idle guest runs its timer step and a full keyframe is taken. A
    /// machine restored from the keyframe runs to the first idle exit, is
    /// put back at the keyframe in place, and must pause at the idle
    /// exit's step again instead of stopping as stalled at the
    /// keyframe's. Needs /dev/kvm; without one the test says so and
    /// passes.
    #[test]
    fn a_restore_in_place_forgets_the_idle_exit_of_a_step_after_the_keyframe() {
        let Ok(kvm) = kvm::open() else {
            eprintln!("skipped: /dev/kvm does not open");
            return;
        };
        let config = config(cpu::default_model(&kvm).unwrap());
        let mut recorded = idle_guest(&config);
        let paused = recorded.run(Some(TIMER_STEP), &mut Ignore).unwrap();
        assert_eq!(paused, Outcome::Paused);
        let mut pages = PagesInMemory::default();
        let keyframe = recorded.keyframe(&mut pages, None).unwrap();
        drop(recorded);

        let chain = std::slice::from_ref(&keyframe);
        let mut m = Machine::restore(&config, chain, &pages, &[], DirtyLog::On).unwrap();
        let first = m.run(Some(IDLE_STEP), &mut Ignore).unwrap();
        assert_eq!(first, Outcome::Paused);
        assert_eq!(m.step(), IDLE_STEP);

        m.restore_in_place(&[&keyframe], &pages, &[]).unwrap();
        assert_eq!(m.step(), TIMER_STEP);
        let again = m.run(Some(IDLE_STEP), &mut Ignore).unwrap();
        assert_eq!(again, Outcome::Paused, "at step {}", m.step());
        assert_eq!(m.step(), IDLE_STEP);
    }

    /// A machine restored from a keyframe taken right at an idle exit
    /// stops as stalled at that step, as the recording did, instead of
    /// running the guest into another idle exit first. The idle guest
    /// runs to its first idle exit and a full keyframe is taken there;
    /// the recording then stops as stalled without a step more. A
    /// machine restored from the keyframe must stop the same way at the
    /// same step. Needs /dev/kvm; without one the test says so and
    /// passes.
    #[test]
    fn a_keyframe_at_an_idle_exit_restores_a_machine_that_stalls_there() {
        let Ok(kvm) = kvm::open() else {
            eprintln!("skipped: /dev/kvm does not open");
            return;
        };
        let config = config(cpu::default_model(&kvm).unwrap());

        // The recording: paused at the idle exit, a keyframe there, then
        // stalled at that step.
        let mut recorded = idle_guest(&config);
        let paused = recorded.run(Some(IDLE_STEP), &mut Ignore).unwrap();
        assert_eq!(paused, Outcome::Paused);
        let mut pages = PagesInMemory::default();
        let keyframe = recorded.keyframe(&mut pages, None).unwrap();
        let ended = recorded.run(None, &mut Ignore).unwrap();
        assert_eq!(ended, Outcome::Stopped(Stop::Stalled));
        assert_eq!(recorded.step(), IDLE_STEP);
        drop(recorded);

        // The machine restored from the keyframe ends as the recording did.
        let chain = std::slice::from_ref(&keyframe);
        let mut m = Machine::restore(&config, chain, &pages, &[], DirtyLog::On).unwrap();
        let restored = m.run(None, &mut Ignore).unwrap();
        assert_eq!(restored, Outcome::Stopped(Stop::Stalled));
        assert_eq!(m.step(), IDLE_STEP);
    }

    /// The page the tests below write as the monitor does, far from the
    /// idle guest's code, and the bytes they write there.
    const SCRATCH_PAGE: u32 = 0x40;
    const SCRATCH_AT: u64 = SCRATCH_PAGE as u64 * PAGE_SIZE as u64;
    const KEPT_BYTE: u8 = 0xa5;
    const LATER_BYTE: u8 = 0x5a;

    /// Writes `byte` at the start of the scratch page and names the page
    /// as written since the machine's last checkpoint, as the dirty log
    /// does for a page the guest wrote.
    fn write_scratch(m: &mut Machine, byte: u8) {
        m.dev
            .ram
            .write(SCRATCH_AT, &[byte])
            .expect("writing scratch byte");
        m.checkpoints.since.insert(SCRATCH_PAGE);
    }

    /// The byte at the start of the scratch page.
    fn scratch(m: &Machine) -> u8 {
        let mut byte = [0];
        m.read_physical(SCRATCH_AT, &mut byte)
            .expect("reading scratch byte");
        byte[0]
    }

    /// A rewind's own writes into memory are not the guest's, so the
    /// dirty log does not name them: no page counts as written since the
    /// checkpoint right after a rewind, and `SCRATCH_PAGE` (rewritten by
    /// the monitor during rewind) is never reported by KVM's dirty log.
    /// Under `KVM_CAP_MANUAL_DIRTY_LOG_PROTECT2`, previously guest-written
    /// pages may intentionally remain sticky-writable across the rewind to
    /// avoid NPT write-protection fault storms, while hosts without manual
    /// protect leave the dirty log completely empty. Needs /dev/kvm;
    /// without one the test says so and passes.
    #[test]
    fn a_rewind_leaves_the_dirty_log_empty() {
        let Ok(kvm) = kvm::open() else {
            eprintln!("skipped: /dev/kvm does not open");
            return;
        };
        let config = config(cpu::default_model(&kvm).unwrap());
        let mut m = idle_guest(&config);
        let paused = m.run(Some(TIMER_STEP), &mut Ignore).unwrap();
        assert_eq!(paused, Outcome::Paused);
        write_scratch(&mut m, KEPT_BYTE);
        let kept = m.checkpoint().unwrap();
        write_scratch(&mut m, LATER_BYTE);

        m.rewind(kept, &NoPages).unwrap();
        assert_eq!(scratch(&m), KEPT_BYTE);
        assert!(m.checkpoints.since.is_empty());
        let dirty = m.dirty_pages().unwrap();
        assert!(
            !dirty.contains(&(SCRATCH_PAGE as usize)),
            "rewind's host RAM write to SCRATCH_PAGE must never appear in KVM's dirty log: {dirty:?}"
        );
        if !m.supports_manual_dirty_log() {
            assert_eq!(dirty, Vec::<usize>::new());
            assert!(m.checkpoints.since.is_empty());
        } else {
            // Draining via `dirty_pages()` clears any sticky-writable guest pages.
            assert_eq!(m.dirty_pages().unwrap(), Vec::<usize>::new());
        }
    }

    /// A restore in place writes pages as a rewind does, and leaves the
    /// dirty log as empty: the log is read once, before the pages are
    /// written. The idle guest runs its timer step with the scratch page
    /// written, and a full keyframe is taken. A machine restored from the
    /// keyframe has the page written again and is put back at the
    /// keyframe in place, which must put the keyframe's byte back and
    /// leave the dirty log with no page to name. Needs /dev/kvm; without
    /// one the test says so and passes.
    #[test]
    fn a_restore_in_place_leaves_the_dirty_log_empty() {
        let Ok(kvm) = kvm::open() else {
            eprintln!("skipped: /dev/kvm does not open");
            return;
        };
        let config = config(cpu::default_model(&kvm).unwrap());
        let mut recorded = idle_guest(&config);
        let paused = recorded.run(Some(TIMER_STEP), &mut Ignore).unwrap();
        assert_eq!(paused, Outcome::Paused);
        write_scratch(&mut recorded, KEPT_BYTE);
        let mut pages = PagesInMemory::default();
        let keyframe = recorded.keyframe(&mut pages, None).unwrap();
        drop(recorded);

        let chain = std::slice::from_ref(&keyframe);
        let mut m = Machine::restore(&config, chain, &pages, &[], DirtyLog::On).unwrap();
        write_scratch(&mut m, LATER_BYTE);

        m.restore_in_place(&[&keyframe], &pages, &[]).unwrap();
        assert_eq!(scratch(&m), KEPT_BYTE);
        assert_eq!(m.dirty_pages().unwrap(), Vec::<usize>::new());
        assert!(m.checkpoints.since.is_empty());
    }

    /// A rewind puts a page back as zero when the machine's origin had
    /// the page as zero, without asking the origin for the page's
    /// contents. The machine here has no kernel to boot, so a rewind that
    /// made boot's writes again to read the page would fail. The idle
    /// guest runs its timer step and a checkpoint is taken, and the
    /// scratch page, which nothing wrote before, is written. A rewind to
    /// the checkpoint must succeed and leave the page zero. Needs
    /// /dev/kvm; without one the test says so and passes.
    #[test]
    fn a_rewind_zeroes_a_page_boot_did_not_write() {
        let Ok(kvm) = kvm::open() else {
            eprintln!("skipped: /dev/kvm does not open");
            return;
        };
        let config = config(cpu::default_model(&kvm).unwrap());
        let mut m = idle_guest(&config);
        let paused = m.run(Some(TIMER_STEP), &mut Ignore).unwrap();
        assert_eq!(paused, Outcome::Paused);
        let kept = m.checkpoint().unwrap();
        write_scratch(&mut m, LATER_BYTE);

        m.rewind(kept, &NoPages).unwrap();
        assert_eq!(scratch(&m), 0);
    }

    /// A forked checkpoint keeps its pages in a child, copies none of
    /// them, and a rewind puts back each page from the right place: the
    /// child for a page written before the checkpoint, below the MMIO
    /// hole and above it, and a copying checkpoint taken after for the
    /// pages written between the two, as the copy of a build's outputs
    /// nests one. The guest has RAM above the hole. A low and a high
    /// page are written and a forked checkpoint is taken, which must say
    /// that a child holds its pages. The low page is written again and a
    /// copying checkpoint is taken. All of a third page, which nothing
    /// wrote before, and the low and the high page are then written. A
    /// rewind to the copying checkpoint must put back the low page as
    /// that checkpoint copied it, the high page from the child, and
    /// zero the third; a rewind to the forked checkpoint must then put
    /// back the low page from the child. Needs /dev/kvm, and a host that
    /// lets a process read its child; without either the test says so
    /// and passes.
    #[test]
    fn a_forked_checkpoint_keeps_its_pages_in_a_child() {
        /// RAM above the MMIO hole, past the 3 GiB below it.
        const HIGH_RAM: u64 = 64 << 20;
        const HIGH_PAGE: u32 = (HIGH_RAM_START / PAGE_SIZE as u64) as u32 + SCRATCH_PAGE;
        const HIGH_AT: u64 = HIGH_PAGE as u64 * PAGE_SIZE as u64;
        const NEW_PAGE: u32 = SCRATCH_PAGE + 1;
        const NEW_AT: u64 = NEW_PAGE as u64 * PAGE_SIZE as u64;
        const BETWEEN_BYTE: u8 = 0x3c;

        let Ok(kvm) = kvm::open() else {
            eprintln!("skipped: /dev/kvm does not open");
            return;
        };
        if !checkpoint::reads_a_child() {
            eprintln!("skipped: this host lets no process read its child's memory");
            return;
        }
        let config = Config {
            mem_bytes: RAM_MAX + HIGH_RAM,
            ..config(cpu::default_model(&kvm).unwrap())
        };
        let mut m = idle_guest(&config);
        let paused = m.run(Some(TIMER_STEP), &mut Ignore).unwrap();
        assert_eq!(paused, Outcome::Paused);

        // Writes `byte` at `at`, in page `page`, as the guest would.
        let write = |m: &mut Machine, page: u32, at: u64, byte: u8| {
            m.dev.ram.write(at, &[byte]).unwrap();
            m.checkpoints.since.insert(page);
        };
        let read = |m: &Machine, at: u64| {
            let mut byte = [0];
            m.read_physical(at, &mut byte).unwrap();
            byte[0]
        };

        // The forked checkpoint, whose pages a child holds.
        write(&mut m, SCRATCH_PAGE, SCRATCH_AT, KEPT_BYTE);
        write(&mut m, HIGH_PAGE, HIGH_AT, KEPT_BYTE);
        let (forked, held) = m.checkpoint_forked().unwrap();
        assert!(matches!(held, checkpoint::Held::InChild), "{held:?}");

        // The copying checkpoint inside it, and the writes after both.
        write(&mut m, SCRATCH_PAGE, SCRATCH_AT, BETWEEN_BYTE);
        let copied = m.checkpoint().unwrap();
        write(&mut m, SCRATCH_PAGE, SCRATCH_AT, LATER_BYTE);
        write(&mut m, HIGH_PAGE, HIGH_AT, LATER_BYTE);
        write(&mut m, NEW_PAGE, NEW_AT, LATER_BYTE);

        m.rewind(copied, &NoPages).unwrap();
        assert_eq!(read(&m, SCRATCH_AT), BETWEEN_BYTE);
        assert_eq!(read(&m, HIGH_AT), KEPT_BYTE);
        assert_eq!(read(&m, NEW_AT), 0);

        m.rewind(forked, &NoPages).unwrap();
        assert_eq!(read(&m, SCRATCH_AT), KEPT_BYTE);
        assert_eq!(read(&m, HIGH_AT), KEPT_BYTE);
        assert_eq!(read(&m, NEW_AT), 0);
    }

    /// A forked checkpoint keeps a page under a debugger's int3 as the
    /// guest wrote the page, as a copying checkpoint does. The child that
    /// holds the checkpoint's pages has the int3 in its memory, so a
    /// rewind that read the page from the child would leave an int3 that
    /// no debugger knows of. The idle guest runs its timer step, the
    /// scratch page is written, an int3 is written over its first byte,
    /// and a forked checkpoint is taken. The page is written again past
    /// the int3. A rewind to the checkpoint must take the int3 out and
    /// leave the first byte as it was written before the int3. Needs
    /// /dev/kvm; without one the test says so and passes.
    #[test]
    fn a_forked_checkpoint_keeps_the_byte_under_an_int3() {
        let Ok(kvm) = kvm::open() else {
            eprintln!("skipped: /dev/kvm does not open");
            return;
        };
        let config = config(cpu::default_model(&kvm).unwrap());
        let mut m = idle_guest(&config);
        let paused = m.run(Some(TIMER_STEP), &mut Ignore).unwrap();
        assert_eq!(paused, Outcome::Paused);
        write_scratch(&mut m, KEPT_BYTE);
        m.insert_int3(SCRATCH_AT).unwrap();
        let (kept, _held) = m.checkpoint_forked().unwrap();
        m.dev.ram.write(SCRATCH_AT + 1, &[LATER_BYTE]).unwrap();
        m.checkpoints.since.insert(SCRATCH_PAGE);

        m.rewind(kept, &NoPages).unwrap();
        assert!(m.int3s.replaced.is_empty());
        let mut raw = [0u8; 2];
        m.dev.ram.read(SCRATCH_AT, &mut raw).unwrap();
        assert_eq!(raw, [KEPT_BYTE, 0]);
    }

    /// A rewind of a machine restored from a keyframe tells the pages the
    /// keyframe holds from the pages it had as zero: the first get the
    /// keyframe's contents back and the second are zeroed. The idle guest
    /// runs its timer step with the scratch page written, and a full
    /// keyframe is taken. A machine restored from the keyframe takes a
    /// checkpoint, and then has the scratch page and the page after it,
    /// which the keyframe had as zero, both written. A rewind to the
    /// checkpoint must put the keyframe's byte back in the scratch page
    /// and leave the page after it zero. Needs /dev/kvm; without one the
    /// test says so and passes.
    #[test]
    fn a_rewind_tells_a_keyframes_pages_from_its_zero_pages() {
        let Ok(kvm) = kvm::open() else {
            eprintln!("skipped: /dev/kvm does not open");
            return;
        };
        let config = config(cpu::default_model(&kvm).unwrap());
        let mut recorded = idle_guest(&config);
        let paused = recorded.run(Some(TIMER_STEP), &mut Ignore).unwrap();
        assert_eq!(paused, Outcome::Paused);
        write_scratch(&mut recorded, KEPT_BYTE);
        let mut pages = PagesInMemory::default();
        let keyframe = recorded.keyframe(&mut pages, None).unwrap();
        drop(recorded);

        let chain = std::slice::from_ref(&keyframe);
        let mut m = Machine::restore(&config, chain, &pages, &[], DirtyLog::On).unwrap();
        let kept = m.checkpoint().unwrap();
        write_scratch(&mut m, LATER_BYTE);
        let zero_page = SCRATCH_PAGE + 1;
        let zero_at = SCRATCH_AT + PAGE_SIZE as u64;
        m.dev.ram.write(zero_at, &[LATER_BYTE]).unwrap();
        m.checkpoints.since.insert(zero_page);

        m.rewind(kept, &pages).unwrap();
        assert_eq!(scratch(&m), KEPT_BYTE);
        let mut byte = [LATER_BYTE];
        m.read_physical(zero_at, &mut byte).unwrap();
        assert_eq!(byte, [0]);
    }

    /// Rewinding or restoring a VM in place onto the same vCPU preserves its
    /// hardware ASID/VPID, and KVM's `KVM_SET_SREGS` skips flushing the guest
    /// TLB when CR0, CR3, CR4, and EFER are unchanged. A guest that remaps a
    /// virtual address (both global and non-global) to a new frame, populates
    /// the TLB, and is then rewound or restored in place back to the old page
    /// tables must observe the old frame rather than stale TLB translations.
    /// Needs `/dev/kvm`; without one the test says so and passes.
    #[test]
    fn in_place_rewind_and_restore_flush_stale_tlb_entries() {
        let Ok(kvm) = kvm::open() else {
            eprintln!("skipped: /dev/kvm does not open");
            return;
        };

        const PT: u64 = 0x13000;
        const CODE_GPA: u64 = 0x30000;
        const VA_GLOBAL: u64 = 0x0020_0000;
        const VA_NONGLOBAL: u64 = 0x0020_1000;
        const FRAME_A: u64 = 0x0040_0000;
        const FRAME_B: u64 = 0x0040_1000;
        const VAL_A: u64 = 0xaaaa_aaaa_aaaa_aaaa;
        const VAL_B: u64 = 0xbbbb_bbbb_bbbb_bbbb;
        const PTE_GLOBAL: u64 = 0x103; // Present | RW | Global
        const PTE_NONGLOBAL: u64 = 0x003; // Present | RW
        const CR4_PGE: u64 = 1 << 7;

        let cfg = config(cpu::default_model(&kvm).unwrap());
        let mut m = Machine::create(&cfg, DirtyLog::On).unwrap();

        // Identity-map 0..2 MiB with a 2 MiB page, map 2..4 MiB via 4 KiB PT.
        m.dev.ram_write(PML4, &(PDPT | 0x3).to_le_bytes()).unwrap();
        m.dev.ram_write(PDPT, &(PD | 0x3).to_le_bytes()).unwrap();
        m.dev.ram_write(PD, &0x83u64.to_le_bytes()).unwrap();
        m.dev
            .ram_write(PD + 8, &(PT | 0x3).to_le_bytes())
            .unwrap();
        m.dev
            .ram_write(PT, &(FRAME_A | PTE_GLOBAL).to_le_bytes())
            .unwrap();
        m.dev
            .ram_write(PT + 8, &(FRAME_A | PTE_NONGLOBAL).to_le_bytes())
            .unwrap();
        m.dev.ram_write(FRAME_A, &VAL_A.to_le_bytes()).unwrap();
        m.dev.ram_write(FRAME_B, &VAL_B.to_le_bytes()).unwrap();
        for (i, &entry) in cpu::GDT_ENTRIES.iter().enumerate() {
            m.dev
                .ram_write(GDT + (i as u64) * 8, &entry.to_le_bytes())
                .unwrap();
        }

        // Phase 1 (step 1): prime TLB with FRAME_A, exit on PORT_TIMER.
        // Phase 2 (step 2): read VA_GLOBAL -> r8, VA_NONGLOBAL -> r9, exit.
        // Phase 3 (step 3): remap PT[0..2] -> FRAME_B, invlpg both, read -> r10/r11, exit.
        // Phase 4 (step 4): pure read (no writes, leaves dirty log empty) -> r12/r13, exit.
        let code: [u8; 42] = [
            // Phase 1: mov r8,[rdi]; mov r9,[rsi]; out dx,al
            0x4c, 0x8b, 0x07, 0x4c, 0x8b, 0x0e, 0xee,
            // Phase 2: mov r8,[rdi]; mov r9,[rsi]; out dx,al
            0x4c, 0x8b, 0x07, 0x4c, 0x8b, 0x0e, 0xee,
            // Phase 3: mov [rbx],rcx; mov [rbx+8],rbp; invlpg [rdi]; invlpg [rsi];
            //          mov r10,[rdi]; mov r11,[rsi]; out dx,al
            0x48, 0x89, 0x0b, 0x48, 0x89, 0x6b, 0x08, 0x0f, 0x01, 0x3f, 0x0f, 0x01, 0x3e, 0x4c,
            0x8b, 0x17, 0x4c, 0x8b, 0x1e, 0xee,
            // Phase 4: mov r12,[rdi]; mov r13,[rsi]; out dx,al
            0x4c, 0x8b, 0x27, 0x4c, 0x8b, 0x2e, 0xee, 0x90,
        ];
        m.dev.ram_write(CODE_GPA, &code).unwrap();

        cpu::setup_sregs(&m.vcpu).unwrap();
        let mut sregs = m.vcpu.get_sregs().unwrap();
        sregs.cr4 |= CR4_PGE;
        m.vcpu.set_sregs(&sregs).unwrap();
        cpu::setup_fpu(&m.vcpu).unwrap();
        cpu::setup_msrs(&m.vcpu).unwrap();
        let regs = kvm_bindings::kvm_regs {
            rip: CODE_GPA,
            rflags: 0x2,
            rax: 0,
            rdx: u64::from(pv::PORT_TIMER),
            rdi: VA_GLOBAL,
            rsi: VA_NONGLOBAL,
            rbx: PT,
            rcx: FRAME_B | PTE_GLOBAL,
            rbp: FRAME_B | PTE_NONGLOBAL,
            ..Default::default()
        };
        m.vcpu.set_regs(&regs).unwrap();

        // Step 1: capture full keyframe kf1 while mapped to FRAME_A, then
        // restore a fresh VM from kf1 so both in-place checkpoint rewind and
        // in-place keyframe restore can be exercised on Origin::Restored.
        assert_eq!(m.run(Some(1), &mut Ignore).unwrap(), Outcome::Paused);
        let mut pages = PagesInMemory::default();
        let kf1 = m.keyframe(&mut pages, None).unwrap();
        drop(m);

        let mut m =
            Machine::restore(&cfg, std::slice::from_ref(&kf1), &pages, &[], DirtyLog::On).unwrap();
        let cp1 = m.checkpoint().unwrap();

        // Step 2 baseline: reads FRAME_A.
        assert_eq!(m.run(Some(2), &mut Ignore).unwrap(), Outcome::Paused);
        let r2 = m.vcpu.get_regs().unwrap();
        assert_eq!((r2.r8, r2.r9), (VAL_A, VAL_A));

        // Step 3: guest remaps PT to FRAME_B and invalidates TLB; take cp_mid
        // to drain the dirty log so step 4 leaves KVM's dirty log empty.
        assert_eq!(m.run(Some(3), &mut Ignore).unwrap(), Outcome::Paused);
        let r3 = m.vcpu.get_regs().unwrap();
        assert_eq!((r3.r10, r3.r11), (VAL_B, VAL_B));
        let _cp_mid = m.checkpoint().unwrap();

        // Step 4: pure reads refill hardware TLB with FRAME_B with 0 dirty pages.
        assert_eq!(m.run(Some(4), &mut Ignore).unwrap(), Outcome::Paused);
        let r4 = m.vcpu.get_regs().unwrap();
        assert_eq!((r4.r12, r4.r13), (VAL_B, VAL_B));

        // 1. In-place checkpoint rewind from step 4 -> step 1 must flush stale TLB.
        m.rewind(cp1, &pages).unwrap();
        assert_eq!(m.run(Some(2), &mut Ignore).unwrap(), Outcome::Paused);
        let after_rewind = m.vcpu.get_regs().unwrap();
        assert_eq!(
            (after_rewind.r8, after_rewind.r9),
            (VAL_A, VAL_A),
            "in-place rewind read stale TLB mapping (global={:#x}, non-global={:#x})",
            after_rewind.r8,
            after_rewind.r9
        );

        // Advance back through step 3 and step 4 to repopulate stale TLB with FRAME_B.
        assert_eq!(m.run(Some(3), &mut Ignore).unwrap(), Outcome::Paused);
        let _cp_mid2 = m.checkpoint().unwrap();
        assert_eq!(m.run(Some(4), &mut Ignore).unwrap(), Outcome::Paused);

        // 2. In-place keyframe restore from step 4 -> step 1 must also flush stale TLB.
        m.restore_in_place(&[&kf1], &pages, &[]).unwrap();
        assert_eq!(m.run(Some(2), &mut Ignore).unwrap(), Outcome::Paused);
        let after_restore = m.vcpu.get_regs().unwrap();
        assert_eq!(
            (after_restore.r8, after_restore.r9),
            (VAL_A, VAL_A),
            "in-place restore read stale TLB mapping (global={:#x}, non-global={:#x})",
            after_restore.r8,
            after_restore.r9
        );
    }
}
