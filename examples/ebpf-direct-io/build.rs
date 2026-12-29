use std::env;
use std::ffi::OsStr;
use std::path::PathBuf;

use libbpf_cargo::SkeletonBuilder;

const SRC: &str = "src/bpf/direct_io_guard.bpf.c";

fn main() {
    let manifest_dir = PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let sdk_c = manifest_dir.join("../../../sdk/c");
    let out = PathBuf::from(env::var_os("OUT_DIR").expect("OUT_DIR"))
        .join("direct_io_guard.skel.rs");

    SkeletonBuilder::new()
        .source(SRC)
        .clang_args([OsStr::new("-I"), sdk_c.as_os_str()])
        .build_and_generate(&out)
        .expect("build and generate direct_io_guard BPF skeleton");

    println!("cargo:rerun-if-changed={SRC}");
    println!(
        "cargo:rerun-if-changed={}",
        sdk_c.join("falsim-bpf.h").display()
    );
}
