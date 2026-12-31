// The proc macro uses this package's OUT_DIR so callers need no build script.
// Track the BPF inputs that are outside the host dependency graph.
fn main() {
    for path in ["Cargo.toml", "Cargo.lock", "src"] {
        println!("cargo::rerun-if-changed=../../sdk/rust-ebpf/{path}");
    }
    println!("cargo::rerun-if-env-changed=FALSIM_BPF_TOOLCHAIN");
}
