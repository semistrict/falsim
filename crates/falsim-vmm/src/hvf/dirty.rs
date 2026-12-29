//! Dirty page tracking on Hypervisor.framework via stage-2 write protection.
//!
//! HVF does not expose a KVM-style dirty page log. Instead, when dirty logging
//! is enabled, guest RAM is mapped `HV_MEMORY_READ | HV_MEMORY_EXEC`. Each
//! guest write triggers a stage-2 data abort; we record the canonical backing
//! 16 KiB host page in `bits`, record the faulting IPA page in `unprotected`,
//! flip the faulting IPA page to `RWX` with `hv_vm_protect`, and resume. On
//! capture, only the previously unprotected IPA pages are re-protected back to
//! `RX` (coalesced into contiguous runs) and the canonical backing pages are
//! expanded into 4 KiB guest page indices.
//!
//! Splitting `bits` (canonical backing pages) from `unprotected` (faulting IPA
//! pages) keeps non-identity `virtio-fs` DAX aliases exact: writing through an
//! alias unprotects the alias IPA while marking the canonical backing RAM page
//! dirty.

use anyhow::Result;

use crate::hvf::HvfVm;
use crate::hvf::layout::{HOST_PAGE_SIZE, PAGE_SIZE, RAM_BASE};
use crate::hvf::sys::{HV_MEMORY_EXEC, HV_MEMORY_READ, HV_MEMORY_WRITE};

const GUEST_PAGES_PER_HOST: usize = HOST_PAGE_SIZE / PAGE_SIZE;
const WORD_BITS: usize = u64::BITS as usize;

/// Bitmaps of 16 KiB host pages written by the guest since the last drain.
#[derive(Debug)]
pub(crate) struct DirtyTracker {
    host_pages: usize,
    /// Canonical backing host pages modified since the last drain.
    bits: Vec<u64>,
    /// Guest IPA host pages currently mapped `RWX` that must be re-protected to `RX`.
    unprotected: Vec<u64>,
    /// Contiguous range of 16 KiB host pages excluded from write-protection
    /// (the write-only SanCov edge counter arena), kept permanently `RWX`.
    untracked: Option<std::ops::Range<usize>>,
    enabled: bool,
}

impl DirtyTracker {
    pub(crate) fn new(
        ram_len: usize,
        enabled: bool,
        untracked_ipa: Option<std::ops::Range<u64>>,
    ) -> Self {
        let host_pages = ram_len.div_ceil(HOST_PAGE_SIZE);
        let words = host_pages.div_ceil(WORD_BITS);
        let untracked = untracked_ipa.and_then(|r| {
            let start = r.start.checked_sub(RAM_BASE)? as usize;
            let end = r.end.checked_sub(RAM_BASE)? as usize;
            let first = start.div_ceil(HOST_PAGE_SIZE).min(host_pages);
            let last = (end / HOST_PAGE_SIZE).min(host_pages);
            (first < last).then_some(first..last)
        });
        DirtyTracker {
            host_pages,
            bits: vec![0; words],
            unprotected: vec![0; words],
            untracked,
            enabled,
        }
    }

    pub(crate) fn is_enabled(&self) -> bool {
        self.enabled
    }

    /// Enables stage-2 write-protection dirty tracking on a VM that booted with
    /// `DirtyLog::Off`. On partial `hv_vm_protect` failure, restores every
    /// already-protected sub-range back to `RWX` and returns
    /// `Err((cause, rollback_err))` so the caller can poison the machine if
    /// rollback fails.
    pub(crate) fn enable_and_arm_all(
        &mut self,
        vm: &HvfVm,
    ) -> std::result::Result<(), (anyhow::Error, Option<anyhow::Error>)> {
        if self.enabled {
            return Ok(());
        }
        let rx = HV_MEMORY_READ | HV_MEMORY_EXEC;
        let rwx = HV_MEMORY_READ | HV_MEMORY_WRITE | HV_MEMORY_EXEC;
        let mut protected: Vec<(u64, usize)> = Vec::with_capacity(2);
        let apply_result: Result<()> = (|| {
            if let Some(ref skip) = self.untracked {
                if skip.start > 0 {
                    let len = skip.start * HOST_PAGE_SIZE;
                    vm.protect(RAM_BASE, len, rx)?;
                    protected.push((RAM_BASE, len));
                }
                vm.protect(
                    RAM_BASE + (skip.start * HOST_PAGE_SIZE) as u64,
                    (skip.end - skip.start) * HOST_PAGE_SIZE,
                    rwx,
                )?;
                if skip.end < self.host_pages {
                    let ipa = RAM_BASE + (skip.end * HOST_PAGE_SIZE) as u64;
                    let len = (self.host_pages - skip.end) * HOST_PAGE_SIZE;
                    vm.protect(ipa, len, rx)?;
                    protected.push((ipa, len));
                }
            } else {
                let len = self.host_pages * HOST_PAGE_SIZE;
                vm.protect(RAM_BASE, len, rx)?;
                protected.push((RAM_BASE, len));
            }
            Ok(())
        })();
        if let Err(err) = apply_result {
            let mut rollback_err: Option<anyhow::Error> = None;
            for (ipa, len) in protected {
                if let Err(re) = vm.protect(ipa, len, rwx)
                    && rollback_err.is_none()
                {
                    rollback_err = Some(re);
                }
            }
            return Err((err, rollback_err));
        }
        self.bits.fill(0);
        self.unprotected.fill(0);
        self.enabled = true;
        Ok(())
    }

    /// Disables stage-2 write-protection dirty tracking and restores all guest
    /// RAM (including any DAX alias window) to `RWX`.
    pub(crate) fn disable_and_unprotect_all(&mut self, vm: &HvfVm) -> Result<()> {
        if !self.enabled {
            return Ok(());
        }
        let rwx = HV_MEMORY_READ | HV_MEMORY_WRITE | HV_MEMORY_EXEC;
        vm.protect(RAM_BASE, self.host_pages * HOST_PAGE_SIZE, rwx)?;
        self.bits.fill(0);
        self.unprotected.fill(0);
        self.enabled = false;
        Ok(())
    }

    /// Write-protects all tracked guest RAM (leaving any `untracked` SanCov
    /// counter arena mapped `RWX`) and clears the dirty bitmaps only after
    /// `hv_vm_protect` succeeds.
    pub(crate) fn arm_all(&mut self, vm: &HvfVm) -> Result<()> {
        if !self.enabled {
            return Ok(());
        }
        let rx = HV_MEMORY_READ | HV_MEMORY_EXEC;
        let rwx = HV_MEMORY_READ | HV_MEMORY_WRITE | HV_MEMORY_EXEC;
        if let Some(ref skip) = self.untracked {
            if skip.start > 0 {
                vm.protect(RAM_BASE, skip.start * HOST_PAGE_SIZE, rx)?;
            }
            vm.protect(
                RAM_BASE + (skip.start * HOST_PAGE_SIZE) as u64,
                (skip.end - skip.start) * HOST_PAGE_SIZE,
                rwx,
            )?;
            if skip.end < self.host_pages {
                vm.protect(
                    RAM_BASE + (skip.end * HOST_PAGE_SIZE) as u64,
                    (self.host_pages - skip.end) * HOST_PAGE_SIZE,
                    rx,
                )?;
            }
        } else {
            vm.protect(RAM_BASE, self.host_pages * HOST_PAGE_SIZE, rx)?;
        }
        self.bits.fill(0);
        self.unprotected.fill(0);
        Ok(())
    }

    /// Clears `unprotected` bits for guest IPA range `[ipa, ipa + len)` after
    /// remapping that range `RX`, without touching accumulated canonical dirty
    /// bits in `bits`.
    pub(crate) fn mark_ipa_protected(&mut self, ipa: u64, len: usize) {
        if !self.enabled || len == 0 || ipa < RAM_BASE {
            return;
        }
        let start = ((ipa - RAM_BASE) as usize) / HOST_PAGE_SIZE;
        let end = (((ipa - RAM_BASE) as usize) + len)
            .div_ceil(HOST_PAGE_SIZE)
            .min(self.host_pages);
        for h in start..end {
            self.unprotected[h / WORD_BITS] &= !(1u64 << (h % WORD_BITS));
        }
    }

    /// Handles a stage-2 write fault at guest physical address `ipa`, whose
    /// canonical backing address in guest RAM is `backing_ipa`.
    /// Returns `Ok(true)` if `ipa` lies in RAM and was unprotected for retry.
    pub(crate) fn handle_write_fault(
        &mut self,
        vm: &HvfVm,
        ipa: u64,
        backing_ipa: u64,
    ) -> Result<bool> {
        if !self.enabled || ipa < RAM_BASE || backing_ipa < RAM_BASE {
            return Ok(false);
        }
        let fault_page = ((ipa - RAM_BASE) as usize) / HOST_PAGE_SIZE;
        let backing_page = ((backing_ipa - RAM_BASE) as usize) / HOST_PAGE_SIZE;
        if fault_page >= self.host_pages || backing_page >= self.host_pages {
            return Ok(false);
        }
        let page_ipa = RAM_BASE + (fault_page * HOST_PAGE_SIZE) as u64;
        if self
            .untracked
            .as_ref()
            .is_some_and(|r| r.contains(&backing_page))
        {
            vm.protect(
                page_ipa,
                HOST_PAGE_SIZE,
                HV_MEMORY_READ | HV_MEMORY_WRITE | HV_MEMORY_EXEC,
            )?;
            return Ok(true);
        }
        self.bits[backing_page / WORD_BITS] |= 1 << (backing_page % WORD_BITS);
        self.unprotected[fault_page / WORD_BITS] |= 1 << (fault_page % WORD_BITS);
        vm.protect(
            page_ipa,
            HOST_PAGE_SIZE,
            HV_MEMORY_READ | HV_MEMORY_WRITE | HV_MEMORY_EXEC,
        )?;
        Ok(true)
    }

    /// Drains all dirtied canonical backing pages (as 4 KiB guest page numbers
    /// relative to `RAM_BASE`), re-protects all unprotected IPA pages back to
    /// `RX`, and clears tracking bits only after each `protect` call succeeds.
    pub(crate) fn drain(&mut self, vm: &HvfVm, ram_len: usize) -> Result<Vec<usize>> {
        let max_guest_pages = ram_len / PAGE_SIZE;

        // Collect currently unprotected IPA pages without clearing bookkeeping yet.
        let mut unprotected_hosts = Vec::new();
        for (word_idx, &word) in self.unprotected.iter().enumerate() {
            let mut bits = word;
            while bits != 0 {
                let h = word_idx * WORD_BITS + bits.trailing_zeros() as usize;
                if h < self.host_pages {
                    unprotected_hosts.push(h);
                }
                bits &= bits - 1;
            }
        }

        // Re-protect contiguous runs of host pages; clear each run's tracking
        // bits only after `vm.protect` succeeds so a failed call never leaves
        // writable pages untracked.
        let mut i = 0;
        while i < unprotected_hosts.len() {
            let start = unprotected_hosts[i];
            let mut end = start + 1;
            while i + 1 < unprotected_hosts.len() && unprotected_hosts[i + 1] == end {
                i += 1;
                end += 1;
            }
            let ipa = RAM_BASE + (start * HOST_PAGE_SIZE) as u64;
            let len = (end - start) * HOST_PAGE_SIZE;
            vm.protect(ipa, len, HV_MEMORY_READ | HV_MEMORY_EXEC)?;
            for h in start..end {
                self.unprotected[h / WORD_BITS] &= !(1u64 << (h % WORD_BITS));
            }
            i += 1;
        }

        let mut dirty_hosts = Vec::new();
        for (word_idx, word) in self.bits.iter_mut().enumerate() {
            let mut bits = *word;
            if bits == 0 {
                continue;
            }
            *word = 0;
            while bits != 0 {
                let h = word_idx * WORD_BITS + bits.trailing_zeros() as usize;
                if h < self.host_pages {
                    dirty_hosts.push(h);
                }
                bits &= bits - 1;
            }
        }

        let mut guest_pages = Vec::with_capacity(dirty_hosts.len() * GUEST_PAGES_PER_HOST);
        for h in dirty_hosts {
            let first = h * GUEST_PAGES_PER_HOST;
            let last = (first + GUEST_PAGES_PER_HOST).min(max_guest_pages);
            guest_pages.extend(first..last);
        }
        Ok(guest_pages)
    }

    /// Reads all currently dirty canonical backing pages (as 4 KiB guest page
    /// numbers relative to `RAM_BASE`) WITHOUT re-protecting writable IPA pages
    /// back to `RX` or clearing `bits`, so hot working-set pages do not fault
    /// again on subsequent branches.
    pub(crate) fn peek_dirty(&self, ram_len: usize) -> Vec<usize> {
        let max_guest_pages = ram_len / PAGE_SIZE;
        let mut guest_pages = Vec::new();
        for (word_idx, &word) in self.bits.iter().enumerate() {
            let mut bits = word;
            while bits != 0 {
                let h = word_idx * WORD_BITS + bits.trailing_zeros() as usize;
                if h < self.host_pages {
                    let first = h * GUEST_PAGES_PER_HOST;
                    let last = (first + GUEST_PAGES_PER_HOST).min(max_guest_pages);
                    guest_pages.extend(first..last);
                }
                bits &= bits - 1;
            }
        }
        guest_pages
    }

    /// Re-protects ONLY host pages whose 4 KiB guest pages are all contained in
    /// `cold_guest_pages` back to `RX` and clears their dirty/unprotected bits.
    /// Leaves hot host pages writable.
    pub(crate) fn reprotect_cold_guest_pages(
        &mut self,
        vm: &HvfVm,
        cold_guest_pages: &[usize],
    ) -> Result<()> {
        if !self.enabled || cold_guest_pages.is_empty() {
            return Ok(());
        }
        // Count how many 4 KiB sub-pages of each 16 KiB host page are cold.
        let mut counts: std::collections::BTreeMap<usize, u8> = std::collections::BTreeMap::new();
        for &g in cold_guest_pages {
            let h = g / GUEST_PAGES_PER_HOST;
            if h >= self.host_pages
                || self.untracked.as_ref().is_some_and(|r| r.contains(&h))
            {
                continue;
            }
            *counts.entry(h).or_insert(0) += 1;
        }
        let cold_hosts: Vec<usize> = counts
            .into_iter()
            .filter_map(|(h, c)| {
                let expected = GUEST_PAGES_PER_HOST as u8;
                (c >= expected && (self.unprotected[h / WORD_BITS] & (1u64 << (h % WORD_BITS))) != 0)
                    .then_some(h)
            })
            .collect();
        let mut i = 0;
        while i < cold_hosts.len() {
            let start = cold_hosts[i];
            let mut end = start + 1;
            while i + 1 < cold_hosts.len() && cold_hosts[i + 1] == end {
                i += 1;
                end += 1;
            }
            let ipa = RAM_BASE + (start * HOST_PAGE_SIZE) as u64;
            let len = (end - start) * HOST_PAGE_SIZE;
            vm.protect(ipa, len, HV_MEMORY_READ | HV_MEMORY_EXEC)?;
            for h in start..end {
                self.unprotected[h / WORD_BITS] &= !(1u64 << (h % WORD_BITS));
                self.bits[h / WORD_BITS] &= !(1u64 << (h % WORD_BITS));
            }
            i += 1;
        }
        Ok(())
    }
}
