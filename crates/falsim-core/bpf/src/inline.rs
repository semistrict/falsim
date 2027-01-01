//! Kernel entry point for an inline Aya eBPF module compiled by Falsim.
#![no_std]
#![no_main]

include!(env!("FALSIM_INLINE_MODULE"));

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {
        core::hint::spin_loop();
    }
}
