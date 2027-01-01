//! Falsim-owned Rust-to-eBPF (`aya-ebpf`) compiler with content-hash caching.
//!
//! Compiles [`EbpfSpec::RustSource`](falsim_trace::ebpf::EbpfSpec::RustSource)
//! modules on the Falsim host (or Hotbed L0 server) so consumer build systems
//! (Bazel, Nix, offline CI, macOS dev machines) do not need `rustup`, nightly
//! Rust, `rust-src`, or `bpf-linker` inside their own build sandboxes.
//!
//! Compiled ELF64 objects are cached by BLAKE3 content hash under
//! `<cache_dir>/objects/<hash>.bpf.o` and persisted verbatim on
//! [`Spec::ebpf_objects`](falsim_trace::manifest::Spec::ebpf_objects) so
//! recorded runs and replays never invoke a compiler.

use std::collections::HashMap;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Mutex, OnceLock};

use anyhow::{Context, Result, bail};

use super::validate_raw_elf64;

/// Default pinned Rust nightly toolchain used for `bpfel-unknown-none` builds.
pub const DEFAULT_BPF_TOOLCHAIN: &str = "nightly-2026-10-12";

const BPF_TARGET: &str = "bpfel-unknown-none";
const INLINE_BIN: &str = "falsim-inline";
const CACHE_FORMAT_TAG: &[u8] = b"falsim-rust-ebpf-v1\0";

// Embedded standalone template crate and `falsim-ebpf` library source so a
// standalone `falsim` binary compiles `RustSource` without reading the repo.
const TEMPLATE_CARGO_TOML: &str = include_str!("../../bpf/Cargo.toml.in");
const TEMPLATE_CARGO_LOCK: &str = include_str!("../../bpf/Cargo.lock.in");
const TEMPLATE_INLINE_RS: &str = include_str!("../../bpf/src/inline.rs");
const TEMPLATE_FALSIM_EBPF_TOML: &str = include_str!("../../bpf/falsim-ebpf/Cargo.toml.in");
const TEMPLATE_FALSIM_EBPF_LIB: &str = include_str!("../../bpf/falsim-ebpf/src/lib.rs");

const SHT_PROGBITS: u32 = 1;
const SHF_EXECINSTR: u64 = 0x4;

/// Rejects empty source, NUL bytes, host-file-reading macros (`include!`,
/// `include_str!`, `include_bytes!`, `env!`, `option_env!`), and `#[path = ...]`.
pub fn validate_rust_source(source: &str) -> Result<()> {
    if source.trim().is_empty() {
        bail!("Rust eBPF source must not be empty");
    }
    if source.contains('\0') {
        bail!("Rust eBPF source must not contain NUL bytes");
    }

    let tokens = scan_rust_tokens(source);
    let mut i = 0usize;
    let mut use_depth: Option<usize> = None;
    let mut group_depth: usize = 0;

    while i < tokens.len() {
        match &tokens[i] {
            Token::Punct(';') if use_depth.is_some_and(|d| group_depth <= d) => {
                use_depth = None;
            }
            Token::Punct('#') => {
                // Reject `#[path = ...]` and `#![path = ...]` module file loading.
                let mut j = i + 1;
                if matches!(tokens.get(j), Some(Token::Punct('!'))) {
                    j += 1;
                }
                if matches!(tokens.get(j), Some(Token::Punct('[')))
                    && let Some(Token::Ident(attr)) = tokens.get(j + 1)
                    && attr.trim_start_matches("r#") == "path"
                {
                    bail!(
                        "Rust eBPF modules must be self-contained: #[path = ...] attributes are disallowed"
                    );
                }
            }
            Token::Punct('(' | '[' | '{') => {
                group_depth += 1;
            }
            Token::Punct(')' | ']' | '}') => {
                group_depth = group_depth.saturating_sub(1);
                if use_depth.is_some_and(|d| group_depth < d) {
                    use_depth = None;
                }
            }
            Token::Ident(name) => {
                let raw = name.trim_start_matches("r#");
                if raw == "use" {
                    use_depth = Some(group_depth);
                } else if matches!(
                    raw,
                    "env" | "option_env" | "include" | "include_str" | "include_bytes"
                ) {
                    let is_macro_call = matches!(tokens.get(i + 1), Some(Token::Punct('!')))
                        && matches!(tokens.get(i + 2), Some(Token::Punct('(' | '[' | '{')));
                    let preceded_by_path = matches!(
                        (tokens.get(i.saturating_sub(2)), tokens.get(i.saturating_sub(1))),
                        (Some(Token::Punct(':')), Some(Token::Punct(':')))
                    );
                    if is_macro_call || use_depth.is_some() || preceded_by_path {
                        bail!(
                            "Rust eBPF modules must be self-contained: replace {raw}! with a literal or constant defined in the module"
                        );
                    }
                }
            }
            _ => {}
        }
        i += 1;
    }

    Ok(())
}

#[derive(Debug, PartialEq, Eq)]
enum Token {
    Ident(String),
    Punct(char),
}

/// Minimal Rust tokenizer skipping comments, string/raw/C/byte literals, and
/// char literals (while preserving identifiers and punctuation for validation).
fn scan_rust_tokens(src: &str) -> Vec<Token> {
    let bytes = src.as_bytes();
    let n = bytes.len();
    let mut i = 0usize;
    let mut out = Vec::new();

    while i < n {
        let b = bytes[i];
        // Whitespace
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        // Line comment
        if b == b'/' && i + 1 < n && bytes[i + 1] == b'/' {
            i += 2;
            while i < n && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        // Nested block comment
        if b == b'/' && i + 1 < n && bytes[i + 1] == b'*' {
            let mut depth = 1usize;
            i += 2;
            while i < n && depth > 0 {
                if i + 1 < n && bytes[i] == b'/' && bytes[i + 1] == b'*' {
                    depth += 1;
                    i += 2;
                } else if i + 1 < n && bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    depth -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
            }
            continue;
        }
        // Raw string literals: r"...", r#"..."#, br"...", cr"..."
        if let Some(next_i) = try_skip_raw_string(bytes, i) {
            i = next_i;
            continue;
        }
        // Normal / byte / C string literals: "...", b"...", c"..."
        if b == b'"'
            || ((b == b'b' || b == b'c') && i + 1 < n && bytes[i + 1] == b'"')
        {
            if b != b'"' {
                i += 1;
            }
            i += 1;
            while i < n {
                if bytes[i] == b'\\' && i + 1 < n {
                    i += 2;
                } else if bytes[i] == b'"' {
                    i += 1;
                    break;
                } else {
                    i += 1;
                }
            }
            continue;
        }
        // Char or byte literal `'x'`, `'\n'`, `b'x'` (distinguished from lifetimes `'a`).
        if b == b'\'' || (b == b'b' && i + 1 < n && bytes[i + 1] == b'\'') {
            let start = if b == b'b' { i + 1 } else { i };
            if let Some(end) = try_skip_char_literal(bytes, start) {
                i = end;
                continue;
            }
            i += 1;
            continue;
        }
        // Raw identifier `r#ident`
        if b == b'r'
            && i + 2 < n
            && bytes[i + 1] == b'#'
            && (bytes[i + 2].is_ascii_alphabetic() || bytes[i + 2] == b'_')
        {
            let start = i;
            i += 2;
            while i < n && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            out.push(Token::Ident(src[start..i].to_string()));
            continue;
        }
        // Regular identifier
        if b.is_ascii_alphabetic() || b == b'_' {
            let start = i;
            i += 1;
            while i < n && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            out.push(Token::Ident(src[start..i].to_string()));
            continue;
        }
        out.push(Token::Punct(b as char));
        i += 1;
    }

    out
}

fn try_skip_raw_string(bytes: &[u8], start: usize) -> Option<usize> {
    let n = bytes.len();
    let mut i = start;
    if matches!(bytes[i], b'b' | b'c') && i + 1 < n && bytes[i + 1] == b'r' {
        i += 2;
    } else if bytes[i] == b'r' {
        i += 1;
    } else {
        return None;
    }
    let mut hashes = 0usize;
    while i < n && bytes[i] == b'#' {
        hashes += 1;
        i += 1;
    }
    if i >= n || bytes[i] != b'"' {
        return None;
    }
    i += 1;
    while i < n {
        if bytes[i] == b'"' {
            let mut matched = 0usize;
            while matched < hashes && i + 1 + matched < n && bytes[i + 1 + matched] == b'#' {
                matched += 1;
            }
            if matched == hashes {
                return Some(i + 1 + hashes);
            }
        }
        i += 1;
    }
    Some(n)
}

fn try_skip_char_literal(bytes: &[u8], quote_pos: usize) -> Option<usize> {
    let n = bytes.len();
    if quote_pos + 2 >= n {
        return None;
    }
    if bytes[quote_pos + 1] == b'\\' {
        let mut i = quote_pos + 2;
        while i < n && i < quote_pos + 12 {
            if bytes[i] == b'\'' {
                return Some(i + 1);
            }
            i += 1;
        }
        None
    } else if bytes[quote_pos + 2] == b'\'' {
        Some(quote_pos + 3)
    } else {
        None
    }
}

/// Validates that a compiled Aya ELF64 object contains at least one supported
/// hook section (`fentry/*`, `fexit/*`, `raw_tp/*`, `raw_tracepoint/*`) and no
/// unsupported executable hook sections (allowing `.text` and `.text.*`
/// subprogram sections).
pub fn validate_compiled_aya_elf(bytes: &[u8]) -> Result<()> {
    validate_raw_elf64(bytes)?;
    let e_shoff = u64::from_le_bytes(bytes[40..48].try_into().expect("8-byte slice")) as usize;
    let e_shentsize = u16::from_le_bytes([bytes[58], bytes[59]]) as usize;
    let e_shnum = u16::from_le_bytes([bytes[60], bytes[61]]) as usize;
    let e_shstrndx = u16::from_le_bytes([bytes[62], bytes[63]]) as usize;

    let shstr_hdr = e_shoff + e_shstrndx * e_shentsize;
    let shstr_off =
        u64::from_le_bytes(bytes[shstr_hdr + 24..shstr_hdr + 32].try_into().expect("8")) as usize;
    let shstr_size =
        u64::from_le_bytes(bytes[shstr_hdr + 32..shstr_hdr + 40].try_into().expect("8")) as usize;
    let shstrtab = bytes
        .get(shstr_off..shstr_off.saturating_add(shstr_size))
        .context("ELF64 .shstrtab out of bounds")?;

    let mut found_hook = false;
    for i in 0..e_shnum {
        let off = e_shoff + i * e_shentsize;
        let sh_name = u32::from_le_bytes(bytes[off..off + 4].try_into().expect("4")) as usize;
        let sh_type = u32::from_le_bytes(bytes[off + 4..off + 8].try_into().expect("4"));
        let sh_flags = u64::from_le_bytes(bytes[off + 8..off + 16].try_into().expect("8"));
        let sh_size = u64::from_le_bytes(bytes[off + 32..off + 40].try_into().expect("8"));
        if sh_type != SHT_PROGBITS || (sh_flags & SHF_EXECINSTR) == 0 || sh_size == 0 {
            continue;
        }
        let rest = shstrtab.get(sh_name..).unwrap_or(&[]);
        let end = rest.iter().position(|&b| b == 0).unwrap_or(rest.len());
        let name = std::str::from_utf8(&rest[..end]).unwrap_or("");
        if name == ".text" || name.starts_with(".text.") {
            continue;
        }
        match name.split_once('/') {
            Some(("fentry" | "fexit" | "raw_tp" | "raw_tracepoint", target))
                if !target.is_empty() && !target.contains('/') =>
            {
                found_hook = true;
            }
            _ => {
                bail!(
                    "unsupported Rust eBPF program section {name:?}: specify a target for each fentry, fexit, or raw_tp hook and omit sleepable"
                );
            }
        }
    }

    if !found_hook {
        bail!("compiled Rust eBPF module contains no supported fentry, fexit, or raw_tp hooks");
    }
    Ok(())
}

#[derive(Clone, Debug)]
struct ResolvedToolchain {
    mode: ToolchainMode,
    sysroot_lib: PathBuf,
    bpf_linker_dir: Option<PathBuf>,
    vendor_dir: Option<PathBuf>,
    fingerprint: String,
}

#[derive(Clone, Debug)]
enum ToolchainMode {
    /// Self-contained directory with `bin/cargo` and `bin/rustc`.
    Direct { cargo: PathBuf, rustc: PathBuf },
    /// `rustup run <toolchain> cargo ...`
    Rustup { toolchain: String },
}

fn find_bundled_dir(rel: &str) -> Option<PathBuf> {
    let exe = env::current_exe().ok()?;
    let exe = fs::canonicalize(&exe).unwrap_or(exe);
    let bin_dir = exe.parent()?;
    [
        bin_dir.join("../share/falsim").join(rel),
        bin_dir.join("share/falsim").join(rel),
        bin_dir.join(rel),
    ]
    .into_iter()
    .find(|d| d.is_dir())
}

fn find_bpf_linker(toolchain_dir: Option<&Path>) -> Option<PathBuf> {
    if let Some(p) = env::var_os("FALSIM_BPF_LINKER").filter(|v| !v.is_empty()) {
        let pb = PathBuf::from(p);
        if pb.is_file() {
            return Some(pb);
        }
    }
    if let Some(dir) = toolchain_dir {
        let cand = dir.join("bin/bpf-linker");
        if cand.is_file() {
            return Some(cand);
        }
    }
    if let Ok(exe) = env::current_exe() {
        let exe = fs::canonicalize(&exe).unwrap_or(exe);
        if let Some(bin_dir) = exe.parent() {
            for rel in ["../libexec/falsim-tools/bpf-linker", "bpf-linker"] {
                let cand = bin_dir.join(rel);
                if cand.is_file() {
                    return Some(cand);
                }
            }
        }
    }
    if let Some(path_var) = env::var_os("PATH") {
        for dir in env::split_paths(&path_var) {
            let cand = dir.join("bpf-linker");
            if cand.is_file() {
                return Some(cand);
            }
        }
    }
    if let Some(cargo_home) = env::var_os("CARGO_HOME").filter(|v| !v.is_empty()) {
        let cand = PathBuf::from(cargo_home).join("bin/bpf-linker");
        if cand.is_file() {
            return Some(cand);
        }
    }
    if let Some(home) = env::var_os("HOME").filter(|v| !v.is_empty()) {
        let cand = PathBuf::from(home).join(".cargo/bin/bpf-linker");
        if cand.is_file() {
            return Some(cand);
        }
    }
    None
}

fn find_vendor_dir(toolchain_dir: Option<&Path>) -> Option<PathBuf> {
    if let Some(p) = env::var_os("FALSIM_BPF_VENDOR_DIR").filter(|v| !v.is_empty()) {
        let pb = PathBuf::from(p);
        if pb.is_dir() {
            return Some(pb);
        }
    }
    if let Some(dir) = toolchain_dir {
        let cand = dir.join("vendor");
        if cand.is_dir() {
            return Some(cand);
        }
    }
    find_bundled_dir("bpf-vendor")
}

fn resolve_toolchain() -> Result<ResolvedToolchain> {
    let explicit_dir = env::var_os("FALSIM_BPF_TOOLCHAIN_DIR")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| find_bundled_dir("bpf-toolchain"));

    let toolchain_name = env::var("FALSIM_BPF_TOOLCHAIN")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .unwrap_or_else(|| DEFAULT_BPF_TOOLCHAIN.to_string());

    let mode = if let Some(ref dir) = explicit_dir {
        let cargo = dir.join("bin/cargo");
        let rustc = dir.join("bin/rustc");
        if cargo.is_file() && rustc.is_file() {
            ToolchainMode::Direct { cargo, rustc }
        } else {
            bail!(
                "FALSIM_BPF_TOOLCHAIN_DIR {} is missing bin/cargo or bin/rustc",
                dir.display()
            );
        }
    } else {
        ToolchainMode::Rustup {
            toolchain: toolchain_name.clone(),
        }
    };

    let bpf_linker = find_bpf_linker(explicit_dir.as_deref());
    let vendor_dir = find_vendor_dir(explicit_dir.as_deref());

    let cache_lookup_key = format!(
        "{:?}|{:?}|{:?}",
        mode,
        bpf_linker.as_deref(),
        vendor_dir.as_deref()
    );
    static FINGERPRINT_CACHE: OnceLock<Mutex<HashMap<String, (PathBuf, String)>>> = OnceLock::new();
    let fp_map = FINGERPRINT_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Ok(guard) = fp_map.lock()
        && let Some((sysroot_lib, fingerprint)) = guard.get(&cache_lookup_key)
    {
        return Ok(ResolvedToolchain {
            mode,
            sysroot_lib: sysroot_lib.clone(),
            bpf_linker_dir: bpf_linker
                .as_deref()
                .and_then(Path::parent)
                .map(Path::to_path_buf),
            vendor_dir,
            fingerprint: fingerprint.clone(),
        });
    }

    let (sysroot_out, rustc_ver_out) = match &mode {
        ToolchainMode::Direct { rustc, .. } => {
            let sr = Command::new(rustc)
                .args(["--print", "sysroot"])
                .output()
                .with_context(|| format!("running {} --print sysroot", rustc.display()))?;
            let rv = Command::new(rustc)
                .args(["--version", "--verbose"])
                .output()
                .with_context(|| format!("running {} --version --verbose", rustc.display()))?;
            (sr, rv)
        }
        ToolchainMode::Rustup { toolchain } => {
            let sr = Command::new("rustup")
                .args(["run", toolchain, "rustc", "--print", "sysroot"])
                .output()
                .with_context(|| {
                    format!(
                        "compiling RustSource eBPF requires a BPF toolchain ({toolchain} with rust-src and bpf-linker), FALSIM_BPF_TOOLCHAIN_DIR, or --backend hotbed"
                    )
                })?;
            let rv = Command::new("rustup")
                .args(["run", toolchain, "rustc", "--version", "--verbose"])
                .output()
                .with_context(|| format!("probing rustc version for {toolchain}"))?;
            (sr, rv)
        }
    };

    if !sysroot_out.status.success() || !rustc_ver_out.status.success() {
        bail!(
            "Rust BPF toolchain {toolchain_name:?} is unavailable; install it with:\n  \
             rustup toolchain install {toolchain_name} --profile minimal --component rust-src\n  \
             or run tools/install-bpf-toolchain.sh, set FALSIM_BPF_TOOLCHAIN_DIR, or use --backend hotbed\n{}",
            String::from_utf8_lossy(&sysroot_out.stderr)
        );
    }

    let sysroot = PathBuf::from(String::from_utf8_lossy(&sysroot_out.stdout).trim());
    let rust_src = sysroot.join("lib/rustlib/src/rust/library/core");
    if !rust_src.is_dir() {
        bail!(
            "BPF toolchain at {} is missing the rust-src component (run: rustup component add --toolchain {toolchain_name} rust-src)",
            sysroot.display()
        );
    }
    let sysroot_lib = sysroot.join("lib");

    let Some(linker_path) = bpf_linker else {
        bail!(
            "bpf-linker not found on PATH (or FALSIM_BPF_LINKER); run tools/install-bpf-toolchain.sh or use --backend hotbed"
        );
    };

    let mut linker_cmd = Command::new(&linker_path);
    linker_cmd.arg("--version");
    apply_lib_path(&mut linker_cmd, &sysroot_lib);
    let linker_out = linker_cmd
        .output()
        .with_context(|| format!("running {} --version", linker_path.display()))?;
    if !linker_out.status.success() {
        bail!(
            "bpf-linker at {} failed --version: {}",
            linker_path.display(),
            String::from_utf8_lossy(&linker_out.stderr)
        );
    }

    let fingerprint = format!(
        "{}\n{}",
        String::from_utf8_lossy(&rustc_ver_out.stdout).trim(),
        String::from_utf8_lossy(&linker_out.stdout).trim(),
    );

    if let Ok(mut guard) = fp_map.lock() {
        guard.insert(
            cache_lookup_key,
            (sysroot_lib.clone(), fingerprint.clone()),
        );
    }

    Ok(ResolvedToolchain {
        mode,
        sysroot_lib,
        bpf_linker_dir: linker_path.parent().map(Path::to_path_buf),
        vendor_dir,
        fingerprint,
    })
}

fn apply_lib_path(cmd: &mut Command, sysroot_lib: &Path) {
    let key = if cfg!(target_os = "macos") {
        "DYLD_LIBRARY_PATH"
    } else {
        "LD_LIBRARY_PATH"
    };
    let mut paths = vec![sysroot_lib.to_path_buf()];
    if let Some(existing) = env::var_os(key) {
        paths.extend(env::split_paths(&existing));
    }
    if let Ok(joined) = env::join_paths(paths) {
        cmd.env(key, joined);
    }
}

fn apply_path_prepend(cmd: &mut Command, extra_dirs: &[&Path]) {
    let mut paths: Vec<PathBuf> = extra_dirs.iter().map(|p| p.to_path_buf()).collect();
    if let Some(existing) = env::var_os("PATH") {
        paths.extend(env::split_paths(&existing));
    }
    if let Ok(joined) = env::join_paths(paths) {
        cmd.env("PATH", joined);
    }
}

fn write_if_changed(path: &Path, contents: &str) -> Result<()> {
    if let Ok(existing) = fs::read_to_string(path)
        && existing == contents
    {
        return Ok(());
    }
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("creating {}", parent.display()))?;
    }
    let tmp = path.with_extension(format!("tmp.{}", std::process::id()));
    fs::write(&tmp, contents).with_context(|| format!("writing {}", tmp.display()))?;
    fs::rename(&tmp, path)
        .with_context(|| format!("renaming {} -> {}", tmp.display(), path.display()))?;
    Ok(())
}

fn materialize_template_project(project_dir: &Path, vendor_dir: Option<&Path>) -> Result<()> {
    write_if_changed(&project_dir.join("Cargo.toml"), TEMPLATE_CARGO_TOML)?;
    write_if_changed(&project_dir.join("Cargo.lock"), TEMPLATE_CARGO_LOCK)?;
    write_if_changed(&project_dir.join("src/inline.rs"), TEMPLATE_INLINE_RS)?;
    write_if_changed(
        &project_dir.join("falsim-ebpf/Cargo.toml"),
        TEMPLATE_FALSIM_EBPF_TOML,
    )?;
    write_if_changed(
        &project_dir.join("falsim-ebpf/src/lib.rs"),
        TEMPLATE_FALSIM_EBPF_LIB,
    )?;

    let cargo_cfg_path = project_dir.join(".cargo/config.toml");
    if let Some(vdir) = vendor_dir {
        let escaped = vdir.to_string_lossy().replace('\\', "\\\\").replace('"', "\\\"");
        let cfg = format!(
            "[source.crates-io]\nreplace-with = \"vendored-sources\"\n\n\
             [source.vendored-sources]\ndirectory = \"{escaped}\"\n"
        );
        write_if_changed(&cargo_cfg_path, &cfg)?;
    } else if cargo_cfg_path.exists() {
        let _ = fs::remove_file(&cargo_cfg_path);
    }
    Ok(())
}

fn compute_cache_key(source: &str, fingerprint: &str) -> String {
    let mut h = blake3::Hasher::new();
    h.update(CACHE_FORMAT_TAG);
    for piece in [
        fingerprint,
        TEMPLATE_CARGO_TOML,
        TEMPLATE_CARGO_LOCK,
        TEMPLATE_INLINE_RS,
        TEMPLATE_FALSIM_EBPF_TOML,
        TEMPLATE_FALSIM_EBPF_LIB,
        source,
    ] {
        h.update(&(piece.len() as u64).to_le_bytes());
        h.update(piece.as_bytes());
    }
    h.finalize().to_hex().to_string()
}

/// Compiles a self-contained Aya Rust eBPF module into deterministic BPF ELF64
/// bytes, reusing cached outputs in `cache_dir` by content hash.
pub fn compile_rust_source(source: &str, cache_dir: &Path) -> Result<Vec<u8>> {
    validate_rust_source(source)?;

    let tc = resolve_toolchain()?;
    let key = compute_cache_key(source, &tc.fingerprint);
    let objects_dir = cache_dir.join("objects");
    let cached_obj = objects_dir.join(format!("{key}.bpf.o"));

    // Fast path: content-hash cache hit (no build lock needed).
    if cached_obj.is_file() {
        let bytes = fs::read(&cached_obj)
            .with_context(|| format!("reading cached eBPF object {}", cached_obj.display()))?;
        validate_compiled_aya_elf(&bytes)
            .with_context(|| format!("validating cached eBPF object {}", cached_obj.display()))?;
        return Ok(bytes);
    }

    fs::create_dir_all(&objects_dir)
        .with_context(|| format!("creating {}", objects_dir.display()))?;
    let lock_path = cache_dir.join("build.lock");
    let lock = falsim_store::open_lock(&lock_path)
        .with_context(|| format!("opening {}", lock_path.display()))?;
    lock.lock()
        .with_context(|| format!("locking {}", lock_path.display()))?;

    // Double-checked cache hit after acquiring the build lock.
    if cached_obj.is_file() {
        let bytes = fs::read(&cached_obj)
            .with_context(|| format!("reading cached eBPF object {}", cached_obj.display()))?;
        validate_compiled_aya_elf(&bytes)
            .with_context(|| format!("validating cached eBPF object {}", cached_obj.display()))?;
        return Ok(bytes);
    }

    let project_dir = cache_dir.join("project");
    let sources_dir = cache_dir.join("sources");
    let target_dir = cache_dir.join("target");
    materialize_template_project(&project_dir, tc.vendor_dir.as_deref())?;

    let src_file = sources_dir.join(format!("{key}.rs"));
    write_if_changed(&src_file, source)?;

    let mut cmd = match &tc.mode {
        ToolchainMode::Direct { cargo, rustc } => {
            let mut c = Command::new(cargo);
            c.env("RUSTC", rustc);
            c
        }
        ToolchainMode::Rustup { toolchain } => {
            let mut c = Command::new("rustup");
            c.args(["run", toolchain, "cargo"]);
            c.env_remove("RUSTC");
            c
        }
    };

    cmd.args([
        "build",
        "--locked",
        "--release",
        "-Z",
        "build-std=core",
        "--target",
        BPF_TARGET,
        "--bin",
        INLINE_BIN,
        "--target-dir",
    ])
    .arg(&target_dir);
    if tc.vendor_dir.is_some() {
        cmd.arg("--offline");
    }

    let remap_cache = format!("--remap-path-prefix={}=/falsim-bpf", cache_dir.display());
    let remap_sysroot = format!(
        "--remap-path-prefix={}=/rustc-sysroot",
        tc.sysroot_lib
            .parent()
            .unwrap_or(&tc.sysroot_lib)
            .display()
    );
    let encoded_rustflags = format!("{remap_cache}\x1f{remap_sysroot}");

    cmd.current_dir(&project_dir)
        .env("FALSIM_INLINE_MODULE", &src_file)
        .env("CARGO_ENCODED_RUSTFLAGS", encoded_rustflags)
        .env_remove("RUSTFLAGS")
        .env_remove("RUSTC_WRAPPER")
        .env_remove("RUSTC_WORKSPACE_WRAPPER")
        .env_remove("CARGO_BUILD_BUILD_DIR")
        .env_remove("CARGO_TARGET_DIR");

    apply_lib_path(&mut cmd, &tc.sysroot_lib);
    let mut path_dirs: Vec<&Path> = Vec::new();
    if let Some(ref dir) = tc.bpf_linker_dir {
        path_dirs.push(dir.as_path());
    }
    if let ToolchainMode::Direct { cargo, .. } = &tc.mode
        && let Some(dir) = cargo.parent()
    {
        path_dirs.push(dir);
    }
    if !path_dirs.is_empty() {
        apply_path_prepend(&mut cmd, &path_dirs);
    }

    let output = cmd
        .output()
        .context("invoking cargo for RustSource eBPF compilation")?;
    if !output.status.success() {
        bail!(
            "compiling RustSource eBPF failed:\n{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    let elf_path = target_dir.join(BPF_TARGET).join("release").join(INLINE_BIN);
    let bytes = fs::read(&elf_path)
        .with_context(|| format!("reading compiled BPF object {}", elf_path.display()))?;
    validate_compiled_aya_elf(&bytes)?;

    // Stage-then-commit into the content-addressed cache.
    let tmp_obj = objects_dir.join(format!("{key}.tmp.{}", std::process::id()));
    fs::write(&tmp_obj, &bytes)
        .with_context(|| format!("writing staging cache object {}", tmp_obj.display()))?;
    fs::rename(&tmp_obj, &cached_obj).with_context(|| {
        format!(
            "committing cached eBPF object {} -> {}",
            tmp_obj.display(),
            cached_obj.display()
        )
    })?;

    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_external_inputs_and_path_attributes() {
        for bad in [
            "",
            "   \n  ",
            "mod g { const X: &str = env!(\"HOME\"); }",
            "mod g { const X: Option<&str> = core::option_env!(\"MODE\"); }",
            "mod g { include!(\"/etc/passwd\"); }",
            "mod g { const S: &str = include_str!(\"secret\"); }",
            "mod g { const B: &[u8] = include_bytes!(\"secret\"); }",
            "mod g { use core::option_env as f; }",
            "#[path = \"/etc/passwd\"] mod g {}",
            "#![path = \"foo.rs\"] mod g {}",
        ] {
            assert!(validate_rust_source(bad).is_err(), "expected error for: {bad}");
        }
    }

    #[test]
    fn allows_literals_comments_and_ordinary_identifiers() {
        let good = r##"
        // include! and env! inside comments are ignored
        /* #[path = "ignored"] */
        mod guard {
            use falsim_ebpf::{probe, is_proc};
            fn helper() {
                let env = 42u32;
                let _s = "include_str!(\"/etc/passwd\")";
                let _r = r#"env!("SECRET")"#;
                let _c = c"option_env!";
                let _ch = 'e';
                if !(env == 0) && is_proc!("cladefsd") {
                    probe(c"ok");
                }
            }
        }
        "##;
        validate_rust_source(good).expect("valid self-contained module");
    }

    #[test]
    fn cache_key_is_deterministic_and_sensitive_to_source() {
        let k1 = compute_cache_key("mod a {}", "rustc 1.101");
        let k2 = compute_cache_key("mod a {}", "rustc 1.101");
        let k3 = compute_cache_key("mod b {}", "rustc 1.101");
        let k4 = compute_cache_key("mod a {}", "rustc 1.102");
        assert_eq!(k1, k2);
        assert_ne!(k1, k3);
        assert_ne!(k1, k4);
    }
}
