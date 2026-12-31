//! Assertions and coverage events for Aya programs running in a Falsim guest.
//! Pass C string literals so the verifier sees immutable, terminated names in
//! the object's read-only data. The helpers return zero or a negative errno.
#![no_std]

use core::ffi::{CStr, c_char};

pub use aya_ebpf::{macros, programs};

/// Read the current task name without emitting a BPF-to-BPF `memset` call.
/// The guest loader resolves external calls as kernel functions.
#[inline(always)]
pub fn current_comm() -> Result<[u8; 16], i32> {
    let mut comm = core::mem::MaybeUninit::<[u8; 16]>::uninit();
    // SAFETY: the helper receives a writable TASK_COMM_LEN buffer. Linux
    // copies the task name and zero-pads the entire buffer on success.
    unsafe {
        let rc = aya_ebpf::helpers::generated::bpf_get_current_comm(comm.as_mut_ptr().cast(), 16);
        if rc == 0 {
            Ok(comm.assume_init())
        } else {
            Err(rc as i32)
        }
    }
}

// Declared by guest/linux/falsim_bpf.c. The guest resolves these calls by BTF
// name when loading the object. Inline wrappers leave no BPF subprogram calls.
unsafe extern "C" {
    fn bpf_falsim_probe(name: *const c_char) -> i32;
    fn bpf_falsim_probe_max(name: *const c_char, value: u64) -> i32;
    fn bpf_falsim_state_set(slot: u32, value: u64) -> i32;
    fn bpf_falsim_state_clear(slot: u32) -> i32;
    fn bpf_falsim_fail(id: *const c_char, message: *const c_char) -> i32;
    fn bpf_falsim_point() -> i32;
}

/// Record a coverage event in the guest's shared probe table.
#[inline(always)]
pub fn probe(name: &'static CStr) -> i32 {
    // SAFETY: the static C string is terminated and lives through the call.
    unsafe { bpf_falsim_probe(name.as_ptr()) }
}

/// Record the largest value observed for a named event.
#[inline(always)]
pub fn probe_max(name: &'static CStr, value: u64) -> i32 {
    // SAFETY: the static C string is terminated and lives through the call.
    unsafe { bpf_falsim_probe_max(name.as_ptr(), value) }
}

/// Publish a semantic state in a slot shared with userspace (0 through 31).
#[inline(always)]
pub fn state_set(slot: u32, value: u64) -> i32 {
    // SAFETY: both arguments are scalars and the kernel checks the slot.
    unsafe { bpf_falsim_state_set(slot, value) }
}

/// Deactivate a state slot.
#[inline(always)]
pub fn state_clear(slot: u32) -> i32 {
    // SAFETY: the kernel validates the scalar slot index.
    unsafe { bpf_falsim_state_clear(slot) }
}

/// Report a violation synchronously at the instruction that detected it.
#[inline(always)]
pub fn fail(id: &'static CStr, message: &'static CStr) -> i32 {
    // SAFETY: both pointers refer to static, NUL-terminated strings.
    unsafe { bpf_falsim_fail(id.as_ptr(), message.as_ptr()) }
}

/// Fail the current branch if the invariant does not hold.
#[inline(always)]
pub fn always(condition: bool, id: &'static CStr, message: &'static CStr) -> i32 {
    if condition { 0 } else { fail(id, message) }
}

/// Take a deterministic scheduling point.
#[inline(always)]
pub fn point() -> i32 {
    // SAFETY: this kfunc takes no parameters and retains no guest pointers.
    unsafe { bpf_falsim_point() }
}
