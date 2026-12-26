//! The page tables KVM builds for the inner VMs of an x86 node.
//!
//! A guest with nested KVM keeps page tables for its inner VMs, and KVM runs
//! those on copies, which it brings up to date as it sees the guest write the
//! originals. The guest cannot see the copies, but it sees the memory they
//! lead to, so one that is out of date ends a run's likeness to its replay,
//! or an inner VM's to its own page tables. There are two ways to get one:
//!
//! - Falsim writes the guest's memory for a restore or a rewind, and KVM does
//!   not see that. [`ShadowPages::forget`] is for that.
//!
//! - KVM changes its own page tables and leaves what the CPU cached of them.
//!   It does so as a guest of Hyper-V, whose call it makes for the flush: the
//!   call takes one page table root, and KVM names the one each vCPU loaded
//!   last (`hv_track_root_tdp` in `arch/x86/kvm/kvm_onhyperv.c`, the same in
//!   Linux 6.17 and 7.4). A node's vCPU goes back and forth between
//!   two, the node's and the inner VM's, so the other keeps translations
//!   that let the guest write pages KVM had just write-protected. Neither the
//!   dirty log nor KVM's copies then hear of those writes.
//!
//!   While an inner VM's root is loaded, a second vCPU that never runs has the
//!   node's loaded, so that KVM flushes both. While the node's is loaded, the
//!   node flushes for its inner VMs what it changes itself, and Falsim drops
//!   every root after it reads the dirty log, the one change that KVM makes
//!   to them on Falsim's behalf.

use std::arch::x86_64::__cpuid;
use std::os::fd::AsRawFd;

use anyhow::{Context, Result, bail};
use kvm_bindings::{CpuId, kvm_pre_fault_memory, kvm_userspace_memory_region};
use kvm_ioctls::{VcpuFd, VmFd};

use crate::memory::Mapping;
use crate::{PAGE_SIZE, RAM_MAX, SLOT_SCRATCH};

/// _IOWR(KVMIO, 0xd5, struct kvm_pre_fault_memory)
const KVM_PRE_FAULT_MEMORY: libc::c_ulong = 0xc040_aed5;

/// The first Linux release whose KVM_PRE_FAULT_MEMORY loads a new root where
/// the vCPU's last one was dropped.
const ROOT_RENEWAL_SINCE: (u32, u32) = (6, 15);

/// What a machine with nested KVM does about KVM's page tables for its inner
/// VMs.
pub(crate) struct ShadowPages {
    /// The vCPU that has the node's own root loaded, on a host whose KVM
    /// would not flush it otherwise.
    pub(crate) witness: Option<VcpuFd>,
}

impl ShadowPages {
    /// For a VM whose vCPU has the CPUID `cpuid` and whose memory is set up.
    pub(crate) fn new(vm: &VmFd, cpuid: &CpuId) -> Result<ShadowPages> {
        if !flushes_loaded_roots_only() {
            return Ok(ShadowPages { witness: None });
        }
        if !renews_roots() {
            bail!(
                "nested KVM on a Hyper-V host, such as an Azure VM, needs Linux {}.{} or newer: \
                 this one's KVM would miss writes to the memory of the node's inner VMs",
                ROOT_RENEWAL_SINCE.0,
                ROOT_RENEWAL_SINCE.1,
            );
        }
        ShadowPages::with_witness(vm, cpuid)
    }

    /// With the second vCPU, whatever the host.
    pub(crate) fn with_witness(vm: &VmFd, cpuid: &CpuId) -> Result<ShadowPages> {
        let vcpu = vm
            .create_vcpu(1)
            .context("creating the vCPU that keeps the node's page tables flushed")?;
        // The CPUID has the address width, which sets the root's depth: KVM
        // gives two vCPUs one root when it is the same.
        vcpu.set_cpuid2(cpuid)?;
        let shadow = ShadowPages {
            witness: Some(vcpu),
        };
        shadow.slots_changed()?;
        Ok(shadow)
    }

    /// Makes KVM forget every page table it built for the guest.
    ///
    /// KVM has no call for this, but does it when a memory slot goes away, so
    /// one comes and goes, at an address where the guest has no memory. The
    /// guest cannot tell: KVM builds the tables again as the guest faults.
    pub(crate) fn forget(&self, vm: &VmFd, ram: &Mapping) -> Result<()> {
        for memory_size in [PAGE_SIZE as u64, 0] {
            // SAFETY: the page is the first of RAM, which outlives the VM, and
            // the vCPU does not run before the slot is gone again.
            unsafe {
                vm.set_user_memory_region(kvm_userspace_memory_region {
                    slot: SLOT_SCRATCH,
                    flags: 0,
                    guest_phys_addr: RAM_MAX,
                    memory_size,
                    userspace_addr: ram.host_addr(),
                })
            }
            .context("making KVM drop its copies of the inner VMs' page tables")?;
        }
        self.slots_changed()
    }

    /// To be called after each read of the dirty log, which write-protects the
    /// pages it lists.
    pub(crate) fn dirty_log_read(&self, vm: &VmFd, ram: &Mapping) -> Result<()> {
        if self.witness.is_some() {
            self.forget(vm, ram)?;
        }
        Ok(())
    }

    /// To be called once a memory slot is gone, and every root with it: loads
    /// the node's new one into the second vCPU.
    pub(crate) fn slots_changed(&self) -> Result<()> {
        let Some(witness) = &self.witness else {
            return Ok(());
        };
        loop {
            let mut range = kvm_pre_fault_memory {
                gpa: 0,
                size: PAGE_SIZE as u64,
                ..Default::default()
            };
            // SAFETY: the vCPU is open, and KVM reads and writes only `range`.
            let done = unsafe {
                libc::ioctl(witness.as_raw_fd(), KVM_PRE_FAULT_MEMORY as _, &raw mut range)
            };
            if done == 0 {
                return Ok(());
            }
            let error = std::io::Error::last_os_error();
            // KVM starts nothing while a signal is pending.
            if !matches!(error.raw_os_error(), Some(libc::EINTR | libc::EAGAIN)) {
                return Err(error).context("loading the node's page tables into the second vCPU");
            }
        }
    }
}

/// Whether this host's KVM can load a new root into the second vCPU.
pub(crate) fn renews_roots() -> bool {
    crate::kvm::release().is_some_and(|release| release >= ROOT_RENEWAL_SINCE)
}

/// Whether this host's KVM flushes only the page tables each vCPU has loaded.
fn flushes_loaded_roots_only() -> bool {
    hypervisor().is_some_and(|(name, last_leaf)| {
        last_leaf >= HYPERV_NESTED_FEATURES
            && is_hyperv(name)
            && has_enlightened_flush(__cpuid(HYPERV_NESTED_FEATURES).eax)
    })
}

/// Whether the host is a VM of KVM's.
#[cfg(test)]
pub(crate) fn host_is_a_kvm_vm() -> bool {
    hypervisor()
        .is_some_and(|(name, _)| name.map(u32::to_le_bytes).as_flattened() == b"KVMKVMKVM\0\0\0")
}

/// The name and the last CPUID leaf of the hypervisor the host is a VM of.
fn hypervisor() -> Option<([u32; 3], u32)> {
    let present = __cpuid(1).ecx & (1 << 31) != 0;
    present.then(|| {
        let vendor = __cpuid(HYPERVISOR_VENDOR);
        ([vendor.ebx, vendor.ecx, vendor.edx], vendor.eax)
    })
}

/// The CPUID leaf with a hypervisor's name and its last leaf.
const HYPERVISOR_VENDOR: u32 = 0x4000_0000;

/// The CPUID leaf where Hyper-V says what it offers a hypervisor in its VM.
const HYPERV_NESTED_FEATURES: u32 = 0x4000_000a;

fn is_hyperv(name: [u32; 3]) -> bool {
    name.map(u32::to_le_bytes).as_flattened() == b"Microsoft Hv"
}

/// Whether KVM flushes with a call to Hyper-V, given the features of
/// [`HYPERV_NESTED_FEATURES`]: HV_X64_NESTED_GUEST_MAPPING_FLUSH, which makes
/// it do so on Intel, or HV_X64_NESTED_ENLIGHTENED_TLB, on AMD.
fn has_enlightened_flush(features: u32) -> bool {
    features & (1 << 18 | 1 << 22) != 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hyperv_is_known_by_its_name_and_flush() {
        assert!(is_hyperv([0x7263_694d, 0x666f_736f, 0x7648_2074]));
        // "KVMKVMKVM\0\0\0"
        assert!(!is_hyperv([0x4b4d_564b, 0x564b_4d56, 0x4d]));
        assert!(has_enlightened_flush(1 << 18));
        assert!(has_enlightened_flush(1 << 22));
        assert!(!has_enlightened_flush(1 << 17 | 1 << 19));
    }
}
