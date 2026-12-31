#![no_std]
#![no_main]

use aya_ebpf::{
    macros::{fentry, fexit},
    programs::{FEntryContext, FExitContext},
};
use falsim_ebpf::{always, current_comm, fail, probe, probe_max};

#[inline(always)]
fn is_worker() -> bool {
    let Ok(comm) = current_comm() else {
        fail(c"comm_unavailable", c"cannot identify the writer");
        return false;
    };
    comm[..8] == *b"python3\0"
}

#[fentry(function = "ext4_sync_file")]
pub fn record_sync(_: FEntryContext) -> u32 {
    if is_worker() {
        probe(c"rust_fsync");
    }
    0
}

#[fexit(function = "generic_perform_write")]
pub fn check_write(ctx: FExitContext) -> u32 {
    if !is_worker() {
        return 0;
    }
    // Aya uses bpf_get_func_ret, independent of the kernel's argument count.
    let Ok(written) = ctx.ret::<i64>() else {
        fail(c"retval_unavailable", c"cannot read buffered write result");
        return 0;
    };
    if written > 0 {
        probe(c"buffered_write");
        probe_max(c"buffered_write_bytes", written as u64);
    }
    always(
        written <= 0,
        c"rust_direct_io",
        c"buffered write reached the page cache",
    );
    0
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {
        core::hint::spin_loop();
    }
}
