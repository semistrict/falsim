#![no_std]

//! Freestanding AArch64 shadow code-cache dynamic binary rewriter for
//! deterministic software branch counting and zero-skid preemption.

pub mod aarch64_gpr;
pub mod encode;

#[cfg(all(target_arch = "aarch64", any(target_os = "linux", target_os = "none")))]
pub mod linux_sys;
#[cfg(all(target_arch = "aarch64", any(target_os = "linux", target_os = "none")))]
pub mod runtime;
#[cfg(all(target_arch = "aarch64", any(target_os = "linux", target_os = "none")))]
mod trampolines;
