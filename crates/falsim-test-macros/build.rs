use std::{env, fs, io, path::PathBuf};

fn main() -> io::Result<()> {
    // Cargo excludes nested packages. Ship the standalone SDK manifest and
    // lockfile as templates, then restore their names outside the registry.
    let sdk = PathBuf::from(env::var_os("OUT_DIR").expect("Cargo build directory")).join("sdk");
    fs::create_dir_all(sdk.join("src"))?;
    for file in ["Cargo.toml.in", "Cargo.lock.in", "src/lib.rs", "src/inline.rs"] {
        let source = format!("bpf/{file}");
        println!("cargo::rerun-if-changed={source}");
        fs::copy(source, sdk.join(file.trim_end_matches(".in")))?;
    }
    println!("cargo::rerun-if-env-changed=FALSIM_BPF_TOOLCHAIN");
    Ok(())
}
