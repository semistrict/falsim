//! Shared Linux KVM helpers for `KVM_CAP_MANUAL_DIRTY_LOG_PROTECT2`
//! (`KVM_CLEAR_DIRTY_LOG`) across `x86_64` and `aarch64`.

use std::os::fd::AsRawFd;

use anyhow::{Context, Result};
use kvm_bindings::{
    KVM_CAP_MANUAL_DIRTY_LOG_PROTECT2, KVM_DIRTY_LOG_INITIALLY_SET,
    KVM_DIRTY_LOG_MANUAL_PROTECT_ENABLE, kvm_clear_dirty_log, kvm_clear_dirty_log__bindgen_ty_1,
    kvm_enable_cap,
};
use kvm_ioctls::VmFd;

use crate::layout::PAGE_SIZE;

/// `_IOWR(KVMIO, 0xc0, struct kvm_clear_dirty_log)` on 64-bit Linux (`x86_64` and `aarch64`).
const KVM_CLEAR_DIRTY_LOG: libc::c_ulong = 0xc018_aec0;
/// `_IOW(KVMIO, 0xa3, struct kvm_enable_cap)` on 64-bit Linux (`x86_64` and `aarch64`).
const KVM_ENABLE_CAP: libc::c_ulong = 0x4068_aea3;

const _: () = {
    assert!(size_of::<kvm_clear_dirty_log>() == 24);
    assert!(size_of::<kvm_enable_cap>() == 104);
};

/// 2 MiB alignment for preserving unsplit huge pages when clearing untouched
/// regions under `KVM_DIRTY_LOG_INITIALLY_SET`.
const HUGE_CHUNK_BYTES: u64 = 2 << 20;

/// Negotiated `KVM_CAP_MANUAL_DIRTY_LOG_PROTECT2` capabilities for a VM.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct ManualDirtyLogCaps {
    /// `KVM_DIRTY_LOG_MANUAL_PROTECT_ENABLE` is active: `KVM_GET_DIRTY_LOG`
    /// reads dirty bits without clearing or write-protecting pages.
    pub enabled: bool,
    /// `KVM_DIRTY_LOG_INITIALLY_SET` is active: newly dirty-logged slots start
    /// with all dirty bits set and keep existing huge pages unsplit until
    /// explicitly cleared via `KVM_CLEAR_DIRTY_LOG`.
    pub initially_set: bool,
}

/// Probes and enables `KVM_CAP_MANUAL_DIRTY_LOG_PROTECT2` on `vm` (before any
/// memory slots are registered). Falls back gracefully on older kernels.
pub(crate) fn enable_manual_dirty_log_protect(vm: &VmFd) -> ManualDirtyLogCaps {
    let caps = vm.check_extension_raw(KVM_CAP_MANUAL_DIRTY_LOG_PROTECT2.into());
    if caps <= 0 {
        return ManualDirtyLogCaps::default();
    }
    let supported = caps as u32;
    if (supported & KVM_DIRTY_LOG_MANUAL_PROTECT_ENABLE) == 0 {
        return ManualDirtyLogCaps::default();
    }
    let flags =
        supported & (KVM_DIRTY_LOG_MANUAL_PROTECT_ENABLE | KVM_DIRTY_LOG_INITIALLY_SET);
    let cap = kvm_enable_cap {
        cap: KVM_CAP_MANUAL_DIRTY_LOG_PROTECT2,
        args: [u64::from(flags), 0, 0, 0],
        ..Default::default()
    };
    // `kvm_ioctls::VmFd::enable_cap` is x86_64-only in `kvm-ioctls`, so invoke
    // `KVM_ENABLE_CAP` directly on both x86_64 and aarch64 Linux.
    // SAFETY: `vm` is a valid KVM VM fd and `cap` is a valid `kvm_enable_cap`.
    let rc = unsafe { libc::ioctl(vm.as_raw_fd(), KVM_ENABLE_CAP as _, &raw const cap) };
    if rc != 0 {
        return ManualDirtyLogCaps::default();
    }
    ManualDirtyLogCaps {
        enabled: true,
        initially_set: (flags & KVM_DIRTY_LOG_INITIALLY_SET) != 0,
    }
}

/// Extracts set bit indices from a 4 KiB-page KVM dirty bitmap word-at-a-time
/// using `trailing_zeros()`, skipping empty 256 KiB chunks in one check.
#[cfg(target_arch = "x86_64")]
pub(crate) fn collect_dirty_pages_4k(
    dirty: &[u64],
    num_pages: usize,
    first_page: usize,
    out: &mut Vec<usize>,
) {
    for (wi, &word) in dirty.iter().enumerate() {
        let mut w = word;
        if w == 0 {
            continue;
        }
        let base = wi * 64;
        if base >= num_pages {
            break;
        }
        while w != 0 {
            let tz = w.trailing_zeros() as usize;
            let idx = base + tz;
            if idx < num_pages {
                out.push(first_page + idx);
            }
            w &= w - 1;
        }
    }
}

/// Clears and write-protects the host pages whose bits are set in `bitmap`
/// (one bit per host page relative to the start of `slot`). Returns `Ok(true)`
/// if any page bit was cleared.
pub(crate) fn clear_slot_dirty_bitmap(
    vm: &VmFd,
    slot: u32,
    slot_len: usize,
    host_page_size: usize,
    bitmap: &[u64],
) -> Result<bool> {
    let total_host_pages = slot_len.div_ceil(host_page_size);
    if total_host_pages == 0 || bitmap.is_empty() {
        return Ok(false);
    }
    let total_words = total_host_pages.div_ceil(64);
    let used_words = bitmap.len().min(total_words);
    let last_word_mask = if total_host_pages.is_multiple_of(64) {
        u64::MAX
    } else {
        (1u64 << (total_host_pages % 64)) - 1
    };

    let word_at = |w: usize| -> u64 {
        let v = bitmap[w];
        if w + 1 == total_words {
            v & last_word_mask
        } else {
            v
        }
    };

    let Some(first_word) = (0..used_words).find(|&w| word_at(w) != 0) else {
        return Ok(false);
    };
    let last_word = (first_word..used_words)
        .rfind(|&w| word_at(w) != 0)
        .expect("first_word was non-zero");

    let first_page = (first_word * 64) as u64;
    let end_page = ((last_word + 1) * 64).min(total_host_pages);
    let num_pages = (end_page - first_page as usize) as u32;

    let mut sub: Vec<u64> = (first_word..=last_word).map(word_at).collect();
    let mut arg = kvm_clear_dirty_log {
        slot,
        num_pages,
        first_page,
        __bindgen_anon_1: kvm_clear_dirty_log__bindgen_ty_1 {
            dirty_bitmap: sub.as_mut_ptr().cast(),
        },
    };
    // SAFETY: `vm` is a valid KVM VM fd, `sub` lives across the ioctl and has
    // at least `num_pages.div_ceil(64)` `u64` words, and `first_page` is
    // 64-page aligned with `num_pages` either 64-page aligned or reaching the
    // end of `slot`.
    let rc = unsafe { libc::ioctl(vm.as_raw_fd(), KVM_CLEAR_DIRTY_LOG as _, &raw mut arg) };
    if rc != 0 {
        return Err(std::io::Error::last_os_error())
            .with_context(|| format!("KVM_CLEAR_DIRTY_LOG on slot {slot}"));
    }
    Ok(true)
}

/// Clears and write-protects every host page in `slot`.
pub(crate) fn clear_slot_all_dirty(
    vm: &VmFd,
    slot: u32,
    slot_len: usize,
    host_page_size: usize,
) -> Result<bool> {
    let total_host_pages = slot_len.div_ceil(host_page_size);
    if total_host_pages == 0 {
        return Ok(false);
    }
    let words = vec![u64::MAX; total_host_pages.div_ceil(64)];
    clear_slot_dirty_bitmap(vm, slot, slot_len, host_page_size, &words)
}

/// Clears dirty bits in `slot` for every 2 MiB-aligned GPA chunk that contains
/// zero pages in `touched_guest_pages`. Chunks that contain at least one
/// touched page are left dirty/writable so their 2 MiB NPT huge pages remain
/// unsplit across the first branch after warm boot.
pub(crate) fn clear_slot_untouched_huge_chunks(
    vm: &VmFd,
    slot: u32,
    slot_start_gpa: u64,
    slot_len: usize,
    ram_base: u64,
    host_page_size: usize,
    touched_guest_pages: &[bool],
) -> Result<bool> {
    let total_host_pages = slot_len.div_ceil(host_page_size);
    if total_host_pages == 0 {
        return Ok(false);
    }
    let mut clear_bits = vec![0u64; total_host_pages.div_ceil(64)];
    let slot_end_gpa = slot_start_gpa + slot_len as u64;
    let mut cur_gpa = slot_start_gpa;
    while cur_gpa < slot_end_gpa {
        let next_boundary = ((cur_gpa / HUGE_CHUNK_BYTES) + 1) * HUGE_CHUNK_BYTES;
        let chunk_end = next_boundary.min(slot_end_gpa);
        let first_guest = ((cur_gpa - ram_base) as usize) / PAGE_SIZE;
        let last_guest = (((chunk_end - ram_base) as usize) / PAGE_SIZE).min(touched_guest_pages.len());
        let chunk_touched = first_guest < last_guest
            && touched_guest_pages[first_guest..last_guest]
                .iter()
                .any(|&t| t);
        if !chunk_touched {
            let first_host = ((cur_gpa - slot_start_gpa) as usize) / host_page_size;
            let end_host = (((chunk_end - slot_start_gpa) as usize) / host_page_size)
                .min(total_host_pages);
            for h in first_host..end_host {
                clear_bits[h / 64] |= 1u64 << (h % 64);
            }
        }
        cur_gpa = chunk_end;
    }
    clear_slot_dirty_bitmap(vm, slot, slot_len, host_page_size, &clear_bits)
}
