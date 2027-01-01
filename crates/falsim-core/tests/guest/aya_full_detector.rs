// Standalone Aya eBPF detector exercising every first-class feature inside
// a running Linux KVM Falsim guest:
// - Aya `#[map]` (`HashMap`, `Array`, `PerCpuArray`)
// - Non-inlined Rust helper (`BPF_PSEUDO_CALL` subprogram in `.text`)
// - Load-time BTF CO-RE struct field reads (`core_read!`, `btf_field_exists!`)
// - TGID process tracking across renamed worker threads (`is_tracked_proc`, `is_proc!`)
// - `fexit_retval` across functions with different arities
// - Dynamic formatted failure reporting (`fail_fmt`)
mod aya_full_detector {
    use core::ffi::c_void;

    use aya_ebpf::{
        macros::{fentry, fexit, map},
        maps::{Array, HashMap, PerCpuArray},
        programs::{FEntryContext, FExitContext},
    };
    use falsim_ebpf::{
        btf_field_exists, btf_type_exists, core_read, current_tgid, fail_fmt, fexit_retval,
        is_proc, is_tracked_proc, probe, probe_max, state_set,
    };

    #[map]
    static WRITES_BY_TGID: HashMap<u32, u64> = HashMap::with_max_entries(256, 0);

    #[map]
    static TOTAL_WRITES: Array<u64> = Array::with_max_entries(4, 0);

    #[map]
    static PERCPU_BYTES: PerCpuArray<u64> = PerCpuArray::with_max_entries(2, 0);

    #[inline(never)]
    fn add_percpu_bytes(written: u64) -> u64 {
        if let Some(cpu_bytes) = PERCPU_BYTES.get_ptr_mut(0) {
            unsafe {
                *cpu_bytes += written;
                let total = *cpu_bytes;
                probe_max(c"aya_percpu_bytes", total);
                return total;
            }
        }
        0
    }

    #[inline(never)]
    fn record_tracked_write(tgid: u32, written: u64) -> u64 {
        let prev = unsafe { WRITES_BY_TGID.get(&tgid).copied().unwrap_or(0) };
        let next = prev + 1;
        let _ = WRITES_BY_TGID.insert(&tgid, &next, 0);

        if let Some(slot) = TOTAL_WRITES.get_ptr_mut(0) {
            unsafe {
                *slot += 1;
            }
        }
        // Nested static-to-static call in `.text` exercises same-section
        // unrelocated `BPF_PSEUDO_CALL` linking in `falsim-init`.
        let _ = add_percpu_bytes(written);
        next
    }

    #[fentry(function = "ksys_sync")]
    pub fn on_sync(_ctx: FEntryContext) -> u32 {
        if !is_tracked_proc() || !is_proc!("cladefsd") {
            return 0;
        }
        // Observe `file!()` so any host/cache/linker path leak into the inline
        // source filename changes the compiled BPF ELF bytes.
        let mut h: u64 = 0xcbf29ce484222325;
        let file_bytes = file!().as_bytes();
        let mut i = 0usize;
        while i < file_bytes.len() {
            h ^= file_bytes[i] as u64;
            h = h.wrapping_mul(0x100000001b3);
            i += 1;
        }
        probe_max(c"aya_file_macro_hash", h);
        probe(c"aya_cladefsd_sync");
        0
    }

    #[fexit(function = "vfs_write")]
    pub fn on_vfs_write(ctx: FExitContext) -> u32 {
        if !is_tracked_proc() || !is_proc!("cladefsd") {
            return 0;
        }
        let Ok(written) = fexit_retval::<i64>(&ctx) else {
            return 0;
        };
        if written <= 0 {
            return 0;
        }

        // Exercise CO-RE BTF intrinsics on `struct file *` (arg 0 of vfs_write).
        if btf_type_exists!("file")
            && btf_field_exists!("file", "f_path.dentry")
            && !btf_field_exists!("file", "no_such_field_xyz")
        {
            let file_ptr: *const c_void = ctx.arg::<*const c_void>(0);
            let dentry: *const c_void =
                unsafe { core_read!(file_ptr, "file", "f_path.dentry").unwrap_or(core::ptr::null()) };
            let inode: *const c_void =
                unsafe { core_read!(file_ptr, "file", "f_inode").unwrap_or(core::ptr::null()) };
            let sb: *const c_void =
                unsafe { core_read!(inode, "inode", "i_sb").unwrap_or(core::ptr::null()) };
            if !dentry.is_null() && !inode.is_null() && !sb.is_null() {
                probe(c"aya_core_file_chain");
            }
        }

        let tgid = current_tgid();
        let count = record_tracked_write(tgid, written as u64);
        probe(c"aya_vfs_write");
        probe_max(c"aya_vfs_write_max", written as u64);
        probe_max(c"aya_vfs_write_count", count);
        state_set(25, count);

        if written >= 512 {
            fail_fmt(
                c"aya_buffered_write",
                c"tgid=%llu bytes=%lld writes=%llu",
                &[tgid as u64, written as u64, count],
            );
        }
        0
    }
}
