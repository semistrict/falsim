//! Kernel entry point for a module supplied by #[falsim_test::ebpf].
#![no_std]
#![no_main]

include!(env!("FALSIM_INLINE_MODULE"));

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {
        core::hint::spin_loop();
    }
}
