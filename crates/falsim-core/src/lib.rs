//! The engine behind the `falsim` command and the desktop app: building
//! inputs, executing runs, and finding them again.

// Only falsim-vmm and the command touch memory and the kernel directly.
#![forbid(unsafe_code)]

pub mod accesses;
pub mod bisect;
pub mod check;
pub mod cluster;
pub mod cluster_grpc;
pub mod cluster_session;
pub mod compare;
pub mod compose;
pub mod coverage;
pub mod cpio;
pub mod debug;
pub mod diagnose;
pub mod debuginfod_cache;
pub mod ebpf;
pub mod explore;
pub mod export;
pub mod forward;
pub mod frame_strip;
pub mod gc;
pub use falsim_vmm::gdb_regs;
pub mod guest_control;
pub(crate) mod guest_ltl;
pub mod guest_path;
pub mod home;
pub mod host_instructions;
pub mod hotbed_backend;
pub mod image;
pub mod inspect;
pub mod intervention;
pub mod keyframes;
pub mod link_map;
pub mod maps;
pub mod nix;
pub mod oci;
pub mod pmu;
pub mod progress;
pub mod prune;
mod recovery;
pub mod run;
pub mod tracing;
pub mod scorecard;
pub mod session_db;
#[cfg(test)]
mod settle;
#[cfg(test)]
mod surface_parity_tests;
pub mod source_cache;
pub mod source_lists;
pub mod state;
pub use falsim_vmm::threads;
pub mod tree;
pub(crate) mod video_overlay;

pub use home::{Guest, Home};
pub use falsim_store::skip_syncs;

/// This build, as `falsim --version` and run manifests name it: its
/// version, and in parentheses the commit it was built from when the
/// build knew it, as in `0.4.1 (5a6d5c6b072e)`.
pub const VERSION: &str = env!("FALSIM_VERSION");
pub use run::{
    AtExit, Created, Echo, Execution, Keyframes, Manifest, Run, RunOutcome, Source, Spec, SpecExt,
    TimeLimit,
};

/// The error for a state the engine should never reach, such as a replay
/// that stopped for a reason nothing asked for: `doing` says what was
/// going on and `came_to` is the state, in its Rust form, for the bug
/// report. A person cannot act on the state, so the message says the
/// fault is Falsim's and asks for a report.
pub fn internal_error(doing: &str, came_to: impl std::fmt::Debug) -> anyhow::Error {
    anyhow::anyhow!(
        "internal error: {doing} came to {came_to:?}. This is a gap in Falsim, not in the \
         program: please report it with `falsim bugreport <run>`"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_internal_error_names_the_state_and_asks_for_a_report() {
        // The message is built from what was going on and the state the
        // engine came to, and sends the reader to falsim bugreport.
        let error = internal_error("a single step replayed", Some(7));
        assert_eq!(
            error.to_string(),
            "internal error: a single step replayed came to Some(7). This is a gap in Falsim, \
             not in the program: please report it with `falsim bugreport <run>`"
        );
    }
}
