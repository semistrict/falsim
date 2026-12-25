//! Shared ARM64 guest layout, device tree, Linux `Image` loader, and 4 KiB
//! page-table walker used by both macOS Hypervisor.framework and Linux ARM64 KVM.

pub mod boot;
pub mod debug;
pub mod fdt;
#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
pub(crate) mod icache_tests;
pub mod layout;
pub mod pagetable;
