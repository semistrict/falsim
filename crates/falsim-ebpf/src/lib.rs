//! Guest-kernel assertions, probes, TGID process tracking, and BTF CO-RE
//! helpers for Aya eBPF programs running in a Falsim VM.
//!
//! Pass static C string literals (`c"..."`) so the Linux BPF verifier sees
//! immutable, NUL-terminated names in the object's read-only data section.
//! All kfunc helpers return `0` on success or a negative Linux errno.
#![no_std]

use core::cell::UnsafeCell;
use core::ffi::{CStr, c_char, c_void};
use core::mem::{MaybeUninit, size_of};

pub use aya_ebpf::{Argument, macros, maps, programs};

// Marker static in `.falsim.tracked_tgids`. When `falsim-init` loads an object
// referencing this section, it creates a `BPF_MAP_TYPE_LRU_HASH` (`u32 tgid ->
// u64 proc_mask`) populated by auto-attached `sched_process_exec` and
// `sched_process_fork` hooks and patches references to this symbol with
// `BPF_PSEUDO_MAP_FD`.
#[repr(transparent)]
struct TrackedTgidsMap(UnsafeCell<u64>);

// SAFETY: BPF programs never dereference `TrackedTgidsMap` directly; its
// address is rewritten by `falsim-init` into a kernel BPF map file descriptor
// passed to `bpf_map_lookup_elem`.
unsafe impl Sync for TrackedTgidsMap {}

#[cfg_attr(target_arch = "bpf", unsafe(link_section = ".falsim.tracked_tgids"))]
static FALSIM_TRACKED_TGIDS: TrackedTgidsMap = TrackedTgidsMap(UnsafeCell::new(0));

/// Return the raw `(tgid << 32) | tid` from `bpf_get_current_pid_tgid`.
#[inline(always)]
pub fn current_pid_tgid() -> u64 {
    // SAFETY: `bpf_get_current_pid_tgid` takes no arguments and is safe in
    // every tracing and raw tracepoint context.
    unsafe { aya_ebpf::helpers::generated::bpf_get_current_pid_tgid() }
}

/// Return the current process TGID (POSIX PID shared by all threads of a process).
#[inline(always)]
pub fn current_tgid() -> u32 {
    (current_pid_tgid() >> 32) as u32
}

/// Return the current kernel thread ID (TID).
#[inline(always)]
pub fn current_tid() -> u32 {
    current_pid_tgid() as u32
}

/// Read the current task `comm` (`TASK_COMM_LEN = 16`, NUL-padded).
#[inline(always)]
pub fn current_comm() -> Result<[u8; 16], i32> {
    let mut comm = MaybeUninit::<[u8; 16]>::uninit();
    // SAFETY: the helper receives a writable 16-byte `TASK_COMM_LEN` stack
    // buffer; Linux copies the task name and zero-pads the rest on success.
    unsafe {
        let rc = aya_ebpf::helpers::generated::bpf_get_current_comm(comm.as_mut_ptr().cast(), 16);
        if rc == 0 {
            Ok(comm.assume_init())
        } else {
            Err(rc as i32)
        }
    }
}

/// Compare the current thread's `comm` against an ASCII/UTF-8 byte slice
/// (without a trailing NUL). Matches threads whose `comm` equals `expected`
/// exactly.
#[inline(always)]
pub fn comm_eq(expected: &[u8]) -> bool {
    let Ok(comm) = current_comm() else {
        return false;
    };
    let mut i = 0usize;
    while i < 16 {
        let want = if i < expected.len() { expected[i] } else { 0 };
        if comm[i] != want {
            return false;
        }
        i += 1;
    }
    true
}

/// Return the 64-bit tracked-process bitmask for the current TGID, or `0` if
/// the current process is not tracked.
///
/// Tracks processes across `execve`, `fork`, and thread `comm` renames (such as
/// Tokio worker threads) using the TGID map populated automatically by
/// `falsim-init` from `track_procs` and [`is_proc!`].
#[inline(always)]
pub fn tracked_proc_mask() -> u64 {
    let tgid = current_tgid();
    // SAFETY: `FALSIM_TRACKED_TGIDS` is relocated by `falsim-init` to a
    // `BPF_MAP_TYPE_LRU_HASH` (`u32 -> u64`) map FD before `BPF_PROG_LOAD`.
    // `tgid` is a valid 4-byte stack key; the returned pointer, if non-null,
    // points to an aligned 8-byte map value valid for the duration of the call.
    unsafe {
        let ptr = aya_ebpf::helpers::generated::bpf_map_lookup_elem(
            FALSIM_TRACKED_TGIDS.0.get().cast(),
            (&raw const tgid).cast(),
        );
        if ptr.is_null() {
            0
        } else {
            *(ptr as *const u64)
        }
    }
}

/// Return `true` if the current process (any thread, including threads that
/// renamed their `comm`, and forked children prior to `exec`) matches any
/// process name configured via `track_procs` or [`is_proc!`].
#[inline(always)]
pub fn is_tracked_proc() -> bool {
    tracked_proc_mask() != 0
}

/// Return `true` if the current process matches the given executable basename
/// (up to 15 bytes) tracked by TGID across `exec`, `fork`, and thread renames.
///
/// `falsim-init` discovers the literal process name automatically at load time
/// and attaches TGID tracking hooks for it without requiring `track_procs` on
/// the outer spec.
#[macro_export]
macro_rules! is_proc {
    ($name:literal) => {{
        unsafe extern "C" {
            #[link_name = concat!("__falsim_proc_bit.", $name)]
            fn __falsim_proc_bit() -> u32;
        }
        // SAFETY: `falsim-init` registers `$name` in the node's TGID tracker
        // and rewrites this call in-place into `mov r0, <bit_index>`.
        let bit = unsafe { __falsim_proc_bit() };
        ($crate::tracked_proc_mask() & (1u64 << (bit & 63))) != 0
    }};
}

/// Read the return value of an `fexit` hook without hardcoding the hooked
/// function's argument count.
///
/// Uses Linux's `bpf_get_func_ret` helper, which the kernel verifier resolves
/// from the hooked function's BTF prototype automatically across kernel updates.
#[inline(always)]
pub fn fexit_retval<T: Argument>(ctx: &programs::FExitContext) -> Result<T, i32> {
    ctx.ret::<T>()
}

/// Resolve the byte offset of a kernel struct field from `/sys/kernel/btf/vmlinux`
/// at load time.
///
/// Supports nested embedded struct paths (e.g. `btf_offset_of!("file", "f_path.dentry")`)
/// and anonymous structs/unions. `falsim-init` rewrites the call in-place into a
/// single `mov r0, <offset>` immediate instruction, failing load if the type or
/// field is missing from the running kernel's BTF.
#[macro_export]
macro_rules! btf_offset_of {
    ($ty:literal, $field:literal) => {{
        unsafe extern "C" {
            #[link_name = concat!("__falsim_btf.offset.", $ty, ".", $field)]
            fn __falsim_btf_offset() -> u32;
        }
        // SAFETY: `falsim-init` resolves `$ty.$field` against `/sys/kernel/btf/vmlinux`
        // and rewrites this call into `mov r0, <byte_offset>` before `BPF_PROG_LOAD`.
        unsafe { __falsim_btf_offset() }
    }};
}

/// Resolve the byte size of a kernel struct field from `/sys/kernel/btf/vmlinux`
/// at load time.
#[macro_export]
macro_rules! btf_field_size {
    ($ty:literal, $field:literal) => {{
        unsafe extern "C" {
            #[link_name = concat!("__falsim_btf.field_size.", $ty, ".", $field)]
            fn __falsim_btf_field_size() -> u32;
        }
        // SAFETY: `falsim-init` rewrites this call into `mov r0, <byte_size>`.
        unsafe { __falsim_btf_field_size() }
    }};
}

/// Return `true` if the named kernel struct field exists in `/sys/kernel/btf/vmlinux`.
#[macro_export]
macro_rules! btf_field_exists {
    ($ty:literal, $field:literal) => {{
        unsafe extern "C" {
            #[link_name = concat!("__falsim_btf.field_exists.", $ty, ".", $field)]
            fn __falsim_btf_field_exists() -> u32;
        }
        // SAFETY: `falsim-init` rewrites this call into `mov r0, 0` or `mov r0, 1`.
        unsafe { __falsim_btf_field_exists() != 0 }
    }};
}

/// Resolve the byte size of a kernel struct/union/type from `/sys/kernel/btf/vmlinux`.
#[macro_export]
macro_rules! btf_type_size {
    ($ty:literal) => {{
        unsafe extern "C" {
            #[link_name = concat!("__falsim_btf.type_size.", $ty)]
            fn __falsim_btf_type_size() -> u32;
        }
        // SAFETY: `falsim-init` rewrites this call into `mov r0, <type_size>`.
        unsafe { __falsim_btf_type_size() }
    }};
}

/// Return `true` if the named kernel type exists in `/sys/kernel/btf/vmlinux`.
#[macro_export]
macro_rules! btf_type_exists {
    ($ty:literal) => {{
        unsafe extern "C" {
            #[link_name = concat!("__falsim_btf.type_exists.", $ty)]
            fn __falsim_btf_type_exists() -> u32;
        }
        // SAFETY: `falsim-init` rewrites this call into `mov r0, 0` or `mov r0, 1`.
        unsafe { __falsim_btf_type_exists() != 0 }
    }};
}

/// Safely read a `Copy` value of type `T` from kernel memory at `base + offset`
/// using `bpf_probe_read_kernel`.
///
/// # Safety
/// `T` must be valid for any initialized bit pattern returned by the kernel
/// (plain integers, pointers, or `#[repr(C)]` POD structs).
#[inline(always)]
pub unsafe fn core_read_at<T: Copy>(base: *const c_void, offset: u32) -> Result<T, i64> {
    if base.is_null() {
        return Err(-14); // -EFAULT
    }
    let mut dst = MaybeUninit::<T>::uninit();
    let src = (base as usize).wrapping_add(offset as usize) as *const c_void;
    // SAFETY: `dst` is writable stack storage of `size_of::<T>()` bytes, and
    // `bpf_probe_read_kernel` performs a fault-safe kernel memory read and
    // initializes `dst` completely when it returns `0`.
    unsafe {
        let rc = aya_ebpf::helpers::generated::bpf_probe_read_kernel(
            dst.as_mut_ptr().cast(),
            size_of::<T>() as u32,
            src,
        );
        if rc == 0 {
            Ok(dst.assume_init())
        } else {
            Err(rc)
        }
    }
}

/// Read a field from a kernel struct pointer using a load-time BTF offset from
/// `/sys/kernel/btf/vmlinux` (zero hardcoded offsets, portable across x86_64
/// and ARM64 kernels).
///
/// Example:
/// ```ignore
/// let dentry: *const core::ffi::c_void =
///     unsafe { falsim_ebpf::core_read!(file_ptr, "file", "f_path.dentry")? };
/// ```
#[macro_export]
macro_rules! core_read {
    ($ptr:expr, $ty:literal, $field:literal) => {
        $crate::core_read_at(($ptr) as *const ::core::ffi::c_void, $crate::btf_offset_of!($ty, $field))
    };
    ($ptr:expr, $ty:literal, $field:literal, $out:ty) => {
        $crate::core_read_at::<$out>(
            ($ptr) as *const ::core::ffi::c_void,
            $crate::btf_offset_of!($ty, $field),
        )
    };
}

// Declared by guest/linux/falsim_bpf.c. The guest loader resolves these calls
// by BTF name when loading the object.
unsafe extern "C" {
    fn bpf_falsim_probe_id(symbol_id: u32) -> i32;
    fn bpf_falsim_probe_max_id(symbol_id: u32, value: u64) -> i32;
    fn bpf_falsim_fail_id(symbol_id: u32, message: *const c_char) -> i32;
    fn bpf_falsim_fail_id_buf(symbol_id: u32, message: *const c_char, message_sz: u32) -> i32;
    fn bpf_falsim_probe(name: *const c_char) -> i32;
    fn bpf_falsim_probe_buf(name: *const c_char, name_sz: u32) -> i32;
    fn bpf_falsim_probe_max(name: *const c_char, value: u64) -> i32;
    fn bpf_falsim_probe_max_buf(name: *const c_char, name_sz: u32, value: u64) -> i32;
    fn bpf_falsim_state_set(slot: u32, value: u64) -> i32;
    fn bpf_falsim_state_clear(slot: u32) -> i32;
    fn bpf_falsim_fail(id: *const c_char, message: *const c_char) -> i32;
    fn bpf_falsim_fail_buf(id: *const c_char, message: *const c_char, message_sz: u32) -> i32;
    fn bpf_falsim_point() -> i32;
}

/// Record a direct-indexed `SymbolId` coverage probe (`0..1024`) with zero
/// string scanning or hashing.
#[inline(always)]
pub fn probe_id(symbol_id: u32) -> i32 {
    // SAFETY: scalar symbol ID validated in-kernel.
    unsafe { bpf_falsim_probe_id(symbol_id) }
}

/// Record the largest value observed for a direct-indexed `SymbolId` max-probe.
#[inline(always)]
pub fn probe_max_id(symbol_id: u32, value: u64) -> i32 {
    // SAFETY: scalar symbol ID and value validated in-kernel.
    unsafe { bpf_falsim_probe_max_id(symbol_id, value) }
}

/// Report an invariant violation addressed by canonical `SymbolId`.
#[inline(always)]
pub fn fail_id(symbol_id: u32, message: &'static CStr) -> i32 {
    // SAFETY: static NUL-terminated message string and scalar symbol ID.
    unsafe { bpf_falsim_fail_id(symbol_id, message.as_ptr()) }
}

/// Report an invariant violation addressed by `SymbolId` with a dynamic buffer.
#[inline(always)]
pub fn fail_id_buf(symbol_id: u32, message: &[u8]) -> i32 {
    // SAFETY: `message` is readable for `message.len()` bytes during the call.
    unsafe { bpf_falsim_fail_id_buf(symbol_id, message.as_ptr().cast(), message.len() as u32) }
}

/// Report a `SymbolId` violation with a formatted `bpf_snprintf` message.
#[inline(always)]
pub fn fail_id_fmt<const N: usize>(symbol_id: u32, fmt: &'static CStr, args: &[u64; N]) -> i32 {
    if N == 0 {
        return fail_id(symbol_id, fmt);
    }
    let mut buf = MaybeUninit::<[u8; 160]>::uninit();
    // SAFETY: `buf` is a 160-byte writable stack buffer, `fmt` is static `.rodata`,
    // and `args` holds `N` `u64` values (`N * 8` bytes).
    unsafe {
        let n = aya_ebpf::helpers::generated::bpf_snprintf(
            buf.as_mut_ptr().cast(),
            160,
            fmt.as_ptr().cast(),
            args.as_ptr().cast_mut(),
            (N * size_of::<u64>()) as u32,
        );
        if n < 0 {
            bpf_falsim_fail_id(symbol_id, fmt.as_ptr())
        } else {
            bpf_falsim_fail_id_buf(symbol_id, buf.as_ptr().cast(), 160)
        }
    }
}

/// Fail the current branch addressed by canonical `SymbolId` if `condition` is false.
#[inline(always)]
pub fn always_id(condition: bool, symbol_id: u32, message: &'static CStr) -> i32 {
    if condition {
        0
    } else {
        fail_id(symbol_id, message)
    }
}

/// Fail the current branch addressed by `SymbolId` with a formatted message.
#[inline(always)]
pub fn always_id_fmt<const N: usize>(
    condition: bool,
    symbol_id: u32,
    fmt: &'static CStr,
    args: &[u64; N],
) -> i32 {
    if condition {
        0
    } else {
        fail_id_fmt(symbol_id, fmt, args)
    }
}

/// Record a coverage event in the guest's shared probe table.
#[inline(always)]
pub fn probe(name: &'static CStr) -> i32 {
    // SAFETY: the static C string is NUL-terminated and lives through the call.
    unsafe { bpf_falsim_probe(name.as_ptr()) }
}

/// Record a coverage event whose name lives in a BPF stack or map buffer.
#[inline(always)]
pub fn probe_buf(name: &[u8]) -> i32 {
    // SAFETY: `name` points to `name.len()` readable bytes for the call duration.
    unsafe { bpf_falsim_probe_buf(name.as_ptr().cast(), name.len() as u32) }
}

/// Record the largest value observed for a named event.
#[inline(always)]
pub fn probe_max(name: &'static CStr, value: u64) -> i32 {
    // SAFETY: the static C string is NUL-terminated and lives through the call.
    unsafe { bpf_falsim_probe_max(name.as_ptr(), value) }
}

/// Record the largest value observed for a dynamically named event buffer.
#[inline(always)]
pub fn probe_max_buf(name: &[u8], value: u64) -> i32 {
    // SAFETY: `name` points to `name.len()` readable bytes for the call duration.
    unsafe { bpf_falsim_probe_max_buf(name.as_ptr().cast(), name.len() as u32, value) }
}

/// Publish a semantic state in a slot shared with userspace (`0..=31`).
#[inline(always)]
pub fn state_set(slot: u32, value: u64) -> i32 {
    // SAFETY: both arguments are scalars and the kernel validates the slot index.
    unsafe { bpf_falsim_state_set(slot, value) }
}

/// Deactivate a semantic state slot (`0..=31`).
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

/// Report a violation with a dynamic message buffer (stack or map bytes).
#[inline(always)]
pub fn fail_buf(id: &'static CStr, message: &[u8]) -> i32 {
    // SAFETY: `id` is a static NUL-terminated C string and `message` is readable
    // for `message.len()` bytes during the call.
    unsafe { bpf_falsim_fail_buf(id.as_ptr(), message.as_ptr().cast(), message.len() as u32) }
}

/// Report a violation with a dynamically formatted `bpf_snprintf` message.
///
/// Format specifiers follow Linux's `bpf_snprintf` rules (e.g. `c"pid=%llu bytes=%lld"`),
/// with each value passed as a `u64` in `args` (up to 12 arguments).
#[inline(always)]
pub fn fail_fmt<const N: usize>(id: &'static CStr, fmt: &'static CStr, args: &[u64; N]) -> i32 {
    if N == 0 {
        return fail(id, fmt);
    }
    let mut buf = MaybeUninit::<[u8; 160]>::uninit();
    // SAFETY: `buf` is a 160-byte writable stack buffer (accepted by
    // `bpf_snprintf` as `ARG_PTR_TO_UNINIT_MEM`, which initializes it on
    // return), `fmt` is a static `.rodata` C string, and `args` holds `N` u64
    // arguments (`N * 8` bytes).
    unsafe {
        let n = aya_ebpf::helpers::generated::bpf_snprintf(
            buf.as_mut_ptr().cast(),
            160,
            fmt.as_ptr().cast(),
            args.as_ptr().cast_mut(),
            (N * size_of::<u64>()) as u32,
        );
        if n < 0 {
            bpf_falsim_fail(id.as_ptr(), fmt.as_ptr())
        } else {
            bpf_falsim_fail_buf(id.as_ptr(), buf.as_ptr().cast(), 160)
        }
    }
}

/// Convenience helper for reporting a violation formatted with one `u64` scalar.
#[inline(always)]
pub fn fail_u64(id: &'static CStr, fmt: &'static CStr, value: u64) -> i32 {
    fail_fmt(id, fmt, &[value])
}

/// Fail the current branch if the invariant does not hold.
#[inline(always)]
pub fn always(condition: bool, id: &'static CStr, message: &'static CStr) -> i32 {
    if condition { 0 } else { fail(id, message) }
}

/// Fail the current branch with a formatted `bpf_snprintf` message if the
/// invariant does not hold.
#[inline(always)]
pub fn always_fmt<const N: usize>(
    condition: bool,
    id: &'static CStr,
    fmt: &'static CStr,
    args: &[u64; N],
) -> i32 {
    if condition {
        0
    } else {
        fail_fmt(id, fmt, args)
    }
}

/// Take a deterministic scheduling point.
#[inline(always)]
pub fn point() -> i32 {
    // SAFETY: this kfunc takes no parameters and retains no guest pointers.
    unsafe { bpf_falsim_point() }
}
