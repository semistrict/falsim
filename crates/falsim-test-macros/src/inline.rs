//! Compile only the annotated module. Cargo owns the kernel dependency graph
//! and the host harness never needs Rust or access to the original ELF.
use std::fs::{self, File};
use std::io::{self, Error};
use std::path::Path;
use std::process::Command;

const SDK: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../sdk/rust-ebpf");
const TARGET: &str = "bpfel-unknown-none";
const BIN: &str = "falsim-inline";

pub(super) fn compile(module: &syn::ItemMod) -> io::Result<Vec<u8>> {
    if module.content.is_none() {
        return Err(Error::other("expected an inline eBPF module"));
    }
    let source = prettyplease::unparse(&syn::File {
        shebang: None,
        attrs: Vec::new(),
        items: vec![syn::Item::Mod(module.clone())],
    });
    let out = Path::new(env!("OUT_DIR"));
    // Multiple integration targets can expand macros concurrently. Hold this
    // lock until we have read the executable Cargo places at the shared path.
    let lock = File::create(out.join("inline.lock"))?;
    lock.lock()?;
    let input = out.join(format!("{}.rs", blake3::hash(source.as_bytes())));
    if !input.exists() {
        let staging = out.join("module.tmp");
        fs::write(&staging, source)?;
        fs::rename(staging, &input)?;
    }
    let target = out.join("bpf");
    let toolchain = option_env!("FALSIM_BPF_TOOLCHAIN").unwrap_or("nightly-2026-10-12");
    // Use a separate target directory to avoid the host Cargo build lock.
    // Do not pass host compiler overrides or a clippy wrapper to nightly.
    let result = Command::new("rustup")
        .args([
            "run",
            toolchain,
            "cargo",
            "build",
            "--locked",
            "--release",
            "-Z",
            "build-std=core",
            "--target",
            TARGET,
            "--features",
            "inline",
            "--bin",
            BIN,
            "--target-dir",
        ])
        .arg(&target)
        .current_dir(SDK)
        .env("FALSIM_INLINE_MODULE", input)
        .env_remove("RUSTC")
        .env_remove("RUSTC_WORKSPACE_WRAPPER")
        .env_remove("RUSTC_WRAPPER")
        .env_remove("CARGO_BUILD_BUILD_DIR")
        .env_remove("CARGO_ENCODED_RUSTFLAGS")
        .env_remove("RUSTFLAGS")
        .output()
        .map_err(|e| Error::other(format!("starting rustup for the eBPF build: {e}")))?;
    if !result.status.success() {
        return Err(Error::other(format!(
            "building eBPF module {} requires {toolchain} with rust-src and bpf-linker on PATH\n{}",
            module.ident,
            String::from_utf8_lossy(&result.stderr)
        )));
    }
    fs::read(target.join(TARGET).join("release").join(BIN))
}
