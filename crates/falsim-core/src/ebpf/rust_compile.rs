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
use falsim_trace::release::{
    FetchConfig, HostPlatform, ensure_bpf_toolchain, is_offline, parse_short_commit,
};

use super::validate_raw_elf64;

/// Default pinned Rust nightly toolchain used for `bpfel-unknown-none` builds.
pub const DEFAULT_BPF_TOOLCHAIN: &str = "nightly-2026-10-12";

const BPF_TARGET: &str = "bpfel-unknown-none";
const INLINE_BIN: &str = "falsim-inline";
const CACHE_FORMAT_TAG: &[u8] = b"falsim-rust-ebpf-v2\0";

// Embedded standalone template crate and `falsim-ebpf` library source so a
// standalone `falsim` binary compiles `RustSource` without reading the repo.
const TEMPLATE_CARGO_TOML: &str = include_str!("../../bpf/Cargo.toml.in");
const TEMPLATE_CARGO_LOCK: &str = include_str!("../../bpf/Cargo.lock.in");
const TEMPLATE_INLINE_RS: &str = include_str!("../../bpf/src/inline.rs");
const TEMPLATE_FALSIM_EBPF_TOML: &str = include_str!("../../bpf/falsim-ebpf/Cargo.toml.in");
const TEMPLATE_FALSIM_EBPF_LIB: &str = include_str!("../../bpf/falsim-ebpf/src/lib.rs");

const SHT_PROGBITS: u32 = 1;
const SHF_EXECINSTR: u64 = 0x4;

/// Early static diagnostics rejecting empty source, NUL bytes, host-input
/// macros (`include!`, `include_str!`, `include_bytes!`, `env!`,
/// `option_env!`), and `#[path = ...]`. Actual build isolation is enforced by
/// [`compile_rust_source`] via an explicit allowlisted environment, private
/// offline `CARGO_HOME`, and pinned target/linker settings.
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
/// hook section (`fentry/*`, `fexit/*`, `raw_tp/*`, `raw_tracepoint/*`,
/// `uprobe/*`, `uretprobe/*`) and no unsupported executable hook sections
/// (allowing `.text` and `.text.*` subprogram sections).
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
            Some(("uprobe" | "uretprobe", rest))
                if rest.split_once(':').is_some_and(|(path, target)| {
                    let valid_path = path.is_empty()
                        || (!path.trim_start_matches('/').is_empty()
                            && !path.starts_with('.')
                            && !path.bytes().any(|b| b < 0x20 || b == 0x7f));
                    valid_path
                        && !target.is_empty()
                        && !target.bytes().any(|b| b < 0x20 || b == 0x7f)
                }) =>
            {
                found_hook = true;
            }
            _ => {
                bail!(
                    "unsupported Rust eBPF program section {name:?}: specify a target for each fentry, fexit, raw_tp, uprobe, or uretprobe hook and omit sleepable"
                );
            }
        }
    }

    if !found_hook {
        bail!(
            "compiled Rust eBPF module contains no supported fentry, fexit, raw_tp, uprobe, or uretprobe hooks"
        );
    }
    Ok(())
}

#[derive(Clone, Debug)]
struct ResolvedToolchain {
    mode: ToolchainMode,
    sysroot_lib: PathBuf,
    bpf_linker: PathBuf,
    vendor_dir: Option<PathBuf>,
    target_arch: String,
    fingerprint: String,
}

#[derive(Clone, Debug)]
enum ToolchainMode {
    /// Self-contained directory with `bin/cargo` and `bin/rustc`.
    Direct { cargo: PathBuf, rustc: PathBuf },
    /// `rustup run <toolchain> cargo ...`
    Rustup { toolchain: String },
}

fn resolve_abs_path(path: PathBuf) -> Result<PathBuf> {
    std::path::absolute(&path)
        .with_context(|| format!("resolving absolute path for {}", path.display()))
}

fn resolve_bpf_target_arch_from(override_val: Option<String>) -> Result<String> {
    let arch = override_val
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| env::consts::ARCH.to_string());
    match arch.as_str() {
        "x86_64" | "aarch64" | "riscv64" | "loongarch64" | "arm" | "powerpc64" | "s390x" => {
            Ok(arch)
        }
        other => bail!(
            "unsupported FALSIM_BPF_TARGET_ARCH {other:?} (expected x86_64, aarch64, riscv64, loongarch64, arm, powerpc64, or s390x)"
        ),
    }
}

fn resolve_bpf_target_arch() -> Result<String> {
    resolve_bpf_target_arch_from(env::var("FALSIM_BPF_TARGET_ARCH").ok())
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

const BUNDLE_MARKER_FILE: &str = ".falsim-bpf-toolchain";

#[derive(Clone, Debug, PartialEq, Eq)]
struct ResolvedToolchainDir {
    root: PathBuf,
    is_bundle: bool,
}

fn resolve_toolchain_dir(raw: PathBuf) -> Result<ResolvedToolchainDir> {
    let dir = resolve_abs_path(raw)?;
    if dir.join("bin/cargo").is_file() && dir.join("bin/rustc").is_file() {
        let is_bundle = dir.join(BUNDLE_MARKER_FILE).is_file();
        return Ok(ResolvedToolchainDir {
            root: dir,
            is_bundle,
        });
    }
    let nested = dir.join("falsim-bpf-toolchain");
    if nested.join("bin/cargo").is_file() && nested.join("bin/rustc").is_file() {
        return Ok(ResolvedToolchainDir {
            root: nested,
            is_bundle: true,
        });
    }
    bail!(
        "FALSIM_BPF_TOOLCHAIN_DIR {} is missing bin/cargo or bin/rustc",
        dir.display()
    );
}

fn find_bpf_linker_from(
    explicit: Option<std::ffi::OsString>,
    toolchain_dir: Option<&ResolvedToolchainDir>,
) -> Result<Option<PathBuf>> {
    if let Some(p) = explicit.filter(|v| !v.is_empty()) {
        let pb = resolve_abs_path(PathBuf::from(p))?;
        if pb.is_file() {
            return Ok(Some(pb));
        }
        bail!(
            "FALSIM_BPF_LINKER {} does not exist or is not a file",
            pb.display()
        );
    }
    if let Some(tc_dir) = toolchain_dir {
        let cand = tc_dir.root.join("bin/bpf-linker");
        if cand.is_file() {
            return Ok(Some(resolve_abs_path(cand)?));
        }
        if tc_dir.is_bundle {
            bail!(
                "BPF toolchain bundle {} is missing bin/bpf-linker; re-extract the archive or set FALSIM_BPF_LINKER",
                tc_dir.root.display()
            );
        }
    }
    if let Ok(exe) = env::current_exe() {
        let exe = fs::canonicalize(&exe).unwrap_or(exe);
        if let Some(bin_dir) = exe.parent() {
            for rel in ["../libexec/falsim-tools/bpf-linker", "bpf-linker"] {
                let cand = bin_dir.join(rel);
                if cand.is_file() {
                    return Ok(Some(resolve_abs_path(cand)?));
                }
            }
        }
    }
    if let Some(path_var) = env::var_os("PATH") {
        for dir in env::split_paths(&path_var) {
            let cand = dir.join("bpf-linker");
            if cand.is_file() {
                return Ok(Some(resolve_abs_path(cand)?));
            }
        }
    }
    if let Some(cargo_home) = env::var_os("CARGO_HOME").filter(|v| !v.is_empty()) {
        let cand = PathBuf::from(cargo_home).join("bin/bpf-linker");
        if cand.is_file() {
            return Ok(Some(resolve_abs_path(cand)?));
        }
    }
    if let Some(home) = env::var_os("HOME").filter(|v| !v.is_empty()) {
        let cand = PathBuf::from(home).join(".cargo/bin/bpf-linker");
        if cand.is_file() {
            return Ok(Some(resolve_abs_path(cand)?));
        }
    }
    Ok(None)
}

fn find_bpf_linker(toolchain_dir: Option<&ResolvedToolchainDir>) -> Result<Option<PathBuf>> {
    find_bpf_linker_from(env::var_os("FALSIM_BPF_LINKER"), toolchain_dir)
}

fn find_vendor_dir_from(
    explicit: Option<std::ffi::OsString>,
    toolchain_dir: Option<&ResolvedToolchainDir>,
) -> Result<Option<PathBuf>> {
    if let Some(p) = explicit.filter(|v| !v.is_empty()) {
        let pb = resolve_abs_path(PathBuf::from(p))?;
        if pb.is_dir() {
            return Ok(Some(pb));
        }
        bail!(
            "FALSIM_BPF_VENDOR_DIR {} does not exist or is not a directory; fix the path or unset FALSIM_BPF_VENDOR_DIR",
            pb.display()
        );
    }
    if let Some(tc_dir) = toolchain_dir {
        let cand = tc_dir.root.join("vendor");
        if cand.is_dir() {
            return Ok(Some(resolve_abs_path(cand)?));
        }
        if tc_dir.is_bundle {
            bail!(
                "BPF toolchain bundle {} is missing vendor/; re-extract the archive or set FALSIM_BPF_VENDOR_DIR",
                tc_dir.root.display()
            );
        }
    }
    find_bundled_dir("bpf-vendor")
        .map(resolve_abs_path)
        .transpose()
}

fn find_vendor_dir(toolchain_dir: Option<&ResolvedToolchainDir>) -> Result<Option<PathBuf>> {
    find_vendor_dir_from(env::var_os("FALSIM_BPF_VENDOR_DIR"), toolchain_dir)
}

#[derive(Clone, Debug)]
struct LocalRustupProbe {
    sysroot_lib: PathBuf,
    rustc_version: String,
    linker_version: String,
}

fn try_probe_local_rustup(toolchain: &str, bpf_linker: &Path) -> Option<LocalRustupProbe> {
    let sysroot_out = Command::new("rustup")
        .args(["run", toolchain, "rustc", "--print", "sysroot"])
        .output()
        .ok()?;
    if !sysroot_out.status.success() {
        return None;
    }
    let rustc_ver_out = Command::new("rustup")
        .args(["run", toolchain, "rustc", "--version", "--verbose"])
        .output()
        .ok()?;
    if !rustc_ver_out.status.success() {
        return None;
    }
    let sysroot = PathBuf::from(String::from_utf8_lossy(&sysroot_out.stdout).trim());
    if !sysroot.join("lib/rustlib/src/rust/library/core").is_dir() {
        return None;
    }
    let sysroot_lib = sysroot.join("lib");
    let mut linker_cmd = Command::new(bpf_linker);
    linker_cmd.arg("--version");
    apply_lib_path(&mut linker_cmd, &sysroot_lib);
    let linker_out = linker_cmd.output().ok()?;
    if !linker_out.status.success() {
        return None;
    }
    Some(LocalRustupProbe {
        sysroot_lib,
        rustc_version: String::from_utf8_lossy(&rustc_ver_out.stdout)
            .trim()
            .to_owned(),
        linker_version: String::from_utf8_lossy(&linker_out.stdout)
            .trim()
            .to_owned(),
    })
}

fn probe_direct_toolchain(
    tc_dir: &ResolvedToolchainDir,
    rustc: &Path,
    bpf_linker: &Path,
) -> Result<(PathBuf, String, String)> {
    let bundled_lib = Some(tc_dir.root.join("lib")).filter(|p| p.is_dir());
    let run_direct_probe = |args: &[&str]| -> Result<std::process::Output> {
        let mut cmd = Command::new(rustc);
        cmd.args(args);
        cmd.env_clear();
        if let Some(ref lib) = bundled_lib {
            apply_isolated_lib_path(&mut cmd, lib);
        }
        if let Some(path) = env::var_os("PATH") {
            cmd.env("PATH", path);
        }
        cmd.output()
            .with_context(|| format!("running {} {}", rustc.display(), args.join(" ")))
    };
    let sysroot_out = run_direct_probe(&["--print", "sysroot"])?;
    let rustc_ver_out = run_direct_probe(&["--version", "--verbose"])?;
    if !sysroot_out.status.success() || !rustc_ver_out.status.success() {
        bail!(
            "BPF toolchain at {} failed rustc probe:\n{}",
            tc_dir.root.display(),
            String::from_utf8_lossy(&sysroot_out.stderr)
        );
    }
    let sysroot = PathBuf::from(String::from_utf8_lossy(&sysroot_out.stdout).trim());
    let rust_src = sysroot.join("lib/rustlib/src/rust/library/core");
    if !rust_src.is_dir() {
        bail!(
            "BPF toolchain at {} is missing the rust-src component",
            sysroot.display()
        );
    }
    let sysroot_lib = sysroot.join("lib");

    let mut linker_cmd = Command::new(bpf_linker);
    linker_cmd.arg("--version");
    linker_cmd.env_clear();
    apply_isolated_lib_path(&mut linker_cmd, &sysroot_lib);
    if let Some(path) = env::var_os("PATH") {
        linker_cmd.env("PATH", path);
    }
    let linker_out = linker_cmd
        .output()
        .with_context(|| format!("running {} --version", bpf_linker.display()))?;
    if !linker_out.status.success() {
        bail!(
            "bpf-linker at {} failed --version: {}",
            bpf_linker.display(),
            String::from_utf8_lossy(&linker_out.stderr)
        );
    }

    Ok((
        sysroot_lib,
        String::from_utf8_lossy(&rustc_ver_out.stdout)
            .trim()
            .to_owned(),
        String::from_utf8_lossy(&linker_out.stdout)
            .trim()
            .to_owned(),
    ))
}

#[derive(Clone, Debug)]
enum ToolchainSelection {
    Direct(ResolvedToolchainDir),
    Rustup {
        toolchain: String,
        bpf_linker: PathBuf,
        probe: LocalRustupProbe,
    },
}

#[allow(
    clippy::too_many_arguments,
    reason = "explicit inputs keep toolchain selection unit-testable without mutating process env"
)]
fn select_toolchain_source_with(
    explicit_dir_env: Option<std::ffi::OsString>,
    bundled_dir: Option<PathBuf>,
    explicit_toolchain_env: Option<String>,
    explicit_linker_env: Option<std::ffi::OsString>,
    explicit_vendor_env: Option<std::ffi::OsString>,
    platform: Result<HostPlatform>,
    pkg_version: &str,
    short_commit: Option<&str>,
    fetch_config: impl FnOnce() -> Result<FetchConfig>,
    probe_local_rustup: impl FnOnce(&str, &Path) -> Option<LocalRustupProbe>,
) -> Result<ToolchainSelection> {
    // 1. Explicit FALSIM_BPF_TOOLCHAIN_DIR -> never touch network.
    if let Some(p) = explicit_dir_env.filter(|v| !v.is_empty()) {
        return Ok(ToolchainSelection::Direct(resolve_toolchain_dir(
            PathBuf::from(p),
        )?));
    }
    // 2. Bundled <bin>/../share/falsim/bpf-toolchain -> never touch network.
    if let Some(dir) = bundled_dir {
        return Ok(ToolchainSelection::Direct(resolve_toolchain_dir(dir)?));
    }

    // Fail closed early if explicit FALSIM_BPF_LINKER or FALSIM_BPF_VENDOR_DIR is invalid.
    let local_linker = find_bpf_linker_from(explicit_linker_env, None)?;
    let _ = find_vendor_dir_from(explicit_vendor_env, None)?;

    let custom_toolchain = explicit_toolchain_env
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    let toolchain_name = custom_toolchain
        .clone()
        .unwrap_or_else(|| DEFAULT_BPF_TOOLCHAIN.to_owned());

    // 3. Local rustup + pinned nightly + rust-src + bpf-linker -> never touch network.
    if let Some(linker) = local_linker
        && let Some(probe) = probe_local_rustup(&toolchain_name, &linker)
    {
        return Ok(ToolchainSelection::Rustup {
            toolchain: toolchain_name,
            bpf_linker: linker,
            probe,
        });
    }

    // Respect explicit non-default FALSIM_BPF_TOOLCHAIN overrides instead of
    // silently substituting the default prebuilt release bundle.
    if let Some(custom) = custom_toolchain
        && custom != DEFAULT_BPF_TOOLCHAIN
    {
        bail!(
            "Rust BPF toolchain {custom:?} with rust-src and bpf-linker is unavailable; install it with:\n  \
             rustup toolchain install {custom} --profile minimal --component rust-src\n  \
             or run tools/install-bpf-toolchain.sh, set FALSIM_BPF_TOOLCHAIN_DIR, or use --backend hotbed"
        );
    }

    // 4. Cached / auto-fetched relocatable BPF toolchain on Linux x86_64/aarch64.
    if let Ok(host_platform) = platform
        && host_platform.bpf_toolchain_asset().is_some()
    {
        let cfg = fetch_config()?;
        let fetched = ensure_bpf_toolchain(pkg_version, short_commit, host_platform, &cfg)
            .with_context(|| {
                format!(
                    "auto-fetching relocatable BPF toolchain for Falsim v{pkg_version} \
                     (set FALSIM_BPF_TOOLCHAIN_DIR, install rustup + {DEFAULT_BPF_TOOLCHAIN} + bpf-linker, \
                     or use --backend hotbed)"
                )
            })?;
        return Ok(ToolchainSelection::Direct(resolve_toolchain_dir(
            fetched.toolchain_root,
        )?));
    }

    bail!(
        "Rust BPF toolchain {toolchain_name:?} with rust-src and bpf-linker is unavailable; install it with:\n  \
         rustup toolchain install {toolchain_name} --profile minimal --component rust-src\n  \
         or run tools/install-bpf-toolchain.sh, set FALSIM_BPF_TOOLCHAIN_DIR, or use --backend hotbed"
    );
}

fn resolve_toolchain() -> Result<ResolvedToolchain> {
    let selection = select_toolchain_source_with(
        env::var_os("FALSIM_BPF_TOOLCHAIN_DIR"),
        find_bundled_dir("bpf-toolchain"),
        env::var("FALSIM_BPF_TOOLCHAIN").ok(),
        env::var_os("FALSIM_BPF_LINKER"),
        env::var_os("FALSIM_BPF_VENDOR_DIR"),
        HostPlatform::current(),
        env!("CARGO_PKG_VERSION"),
        parse_short_commit(crate::VERSION),
        FetchConfig::from_env,
        try_probe_local_rustup,
    )?;

    let target_arch = resolve_bpf_target_arch()?;
    let (mode, direct_dir, bpf_linker, vendor_dir, pre_probe) = match selection {
        ToolchainSelection::Direct(tc_dir) => {
            let Some(bpf_linker) = find_bpf_linker(Some(&tc_dir))? else {
                bail!(
                    "bpf-linker not found in {} or on PATH (or FALSIM_BPF_LINKER); \
                     run tools/install-bpf-toolchain.sh or use --backend hotbed",
                    tc_dir.root.display()
                );
            };
            let vendor_dir = find_vendor_dir(Some(&tc_dir))?;
            let mode = ToolchainMode::Direct {
                cargo: tc_dir.root.join("bin/cargo"),
                rustc: tc_dir.root.join("bin/rustc"),
            };
            (mode, Some(tc_dir), bpf_linker, vendor_dir, None)
        }
        ToolchainSelection::Rustup {
            toolchain,
            bpf_linker,
            probe,
        } => {
            let vendor_dir = find_vendor_dir(None)?;
            (
                ToolchainMode::Rustup { toolchain },
                None,
                bpf_linker,
                vendor_dir,
                Some(probe),
            )
        }
    };

    let cache_lookup_key = format!(
        "{:?}|{}|{:?}|{}",
        mode,
        bpf_linker.display(),
        vendor_dir.as_deref(),
        target_arch
    );
    static FINGERPRINT_CACHE: OnceLock<Mutex<HashMap<String, (PathBuf, String)>>> = OnceLock::new();
    let fp_map = FINGERPRINT_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Ok(guard) = fp_map.lock()
        && let Some((sysroot_lib, fingerprint)) = guard.get(&cache_lookup_key)
    {
        return Ok(ResolvedToolchain {
            mode,
            sysroot_lib: sysroot_lib.clone(),
            bpf_linker,
            vendor_dir,
            target_arch,
            fingerprint: fingerprint.clone(),
        });
    }

    let (sysroot_lib, rustc_version, linker_version) = match (&mode, direct_dir.as_ref(), pre_probe)
    {
        (ToolchainMode::Direct { rustc, .. }, Some(tc_dir), _) => {
            probe_direct_toolchain(tc_dir, rustc, &bpf_linker)?
        }
        (ToolchainMode::Rustup { .. }, _, Some(probe)) => (
            probe.sysroot_lib,
            probe.rustc_version,
            probe.linker_version,
        ),
        _ => bail!("internal error resolving BPF toolchain mode"),
    };

    let fingerprint = format!(
        "{rustc_version}\n{linker_version}\nlinker={}\narch={target_arch}",
        bpf_linker.display(),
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
        bpf_linker,
        vendor_dir,
        target_arch,
        fingerprint,
    })
}

fn lib_path_env_key() -> &'static str {
    if cfg!(target_os = "macos") {
        "DYLD_LIBRARY_PATH"
    } else {
        "LD_LIBRARY_PATH"
    }
}

fn apply_isolated_lib_path(cmd: &mut Command, sysroot_lib: &Path) {
    cmd.env(lib_path_env_key(), sysroot_lib);
}

fn apply_lib_path(cmd: &mut Command, sysroot_lib: &Path) {
    let key = lib_path_env_key();
    let mut paths = vec![sysroot_lib.to_path_buf()];
    if let Some(existing) = env::var_os(key) {
        paths.extend(env::split_paths(&existing));
    }
    if let Ok(joined) = env::join_paths(paths) {
        cmd.env(key, joined);
    }
}

fn joined_path_with_prefix(extra_dirs: &[&Path]) -> Option<std::ffi::OsString> {
    let mut paths: Vec<PathBuf> = extra_dirs.iter().map(|p| p.to_path_buf()).collect();
    if let Some(existing) = env::var_os("PATH") {
        paths.extend(env::split_paths(&existing));
    }
    env::join_paths(paths).ok()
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
    } else {
        match fs::remove_file(&cargo_cfg_path) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(e).with_context(|| {
                    format!("removing stale Cargo config {}", cargo_cfg_path.display())
                });
            }
        }
    }
    Ok(())
}

fn compute_cache_key(source: &str, fingerprint: &str, target_arch: &str) -> String {
    let mut h = blake3::Hasher::new();
    h.update(CACHE_FORMAT_TAG);
    for piece in [
        target_arch,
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

fn has_ancestor_cargo_config(dir: &Path) -> bool {
    let check = |p: &Path| {
        p.ancestors().any(|anc| {
            let dot_cargo = anc.join(".cargo");
            dot_cargo.join("config.toml").is_file() || dot_cargo.join("config").is_file()
        })
    };
    if check(dir) {
        return true;
    }
    if let Ok(physical) = fs::canonicalize(dir)
        && check(&physical)
    {
        return true;
    }
    false
}

/// Exclusive per-build working directory placed under a physical temp root
/// whose ancestor chain contains no `.cargo/config` or `.cargo/config.toml`,
/// preventing Cargo's hierarchical config discovery from inheriting ambient
/// host wrappers or `[env]` overrides (even through symlinked `TMPDIR`).
struct IsolatedWorkDir {
    _dir: tempfile::TempDir,
    physical_path: PathBuf,
}

impl IsolatedWorkDir {
    fn create() -> Result<Self> {
        let mut candidates = vec![env::temp_dir()];
        #[cfg(unix)]
        {
            let tmp = PathBuf::from("/tmp");
            if !candidates.contains(&tmp) {
                candidates.push(tmp);
            }
        }
        Self::create_from(candidates)
    }

    fn create_from(candidates: Vec<PathBuf>) -> Result<Self> {
        let parent = candidates
            .into_iter()
            .filter_map(|p| fs::canonicalize(p).ok())
            .find(|p| p.is_dir() && !has_ancestor_cargo_config(p))
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "cannot create isolated Cargo build directory: every temp root has an ancestor .cargo/config.toml"
                )
            })?;
        let dir = tempfile::Builder::new()
            .prefix("falsim-ebpf-work-")
            .tempdir_in(&parent)
            .with_context(|| {
                format!(
                    "creating exclusive isolated eBPF work dir in {}",
                    parent.display()
                )
            })?;
        let physical_path = fs::canonicalize(dir.path()).with_context(|| {
            format!(
                "canonicalizing isolated eBPF work dir {}",
                dir.path().display()
            )
        })?;
        Ok(Self {
            _dir: dir,
            physical_path,
        })
    }

    fn path(&self) -> &Path {
        &self.physical_path
    }
}

/// Builds an isolated Cargo invocation running in `work_dir/project` (with no
/// ancestor `.cargo/config.toml`), an explicit allowlisted environment, pinned
/// `AYA_BPF_TARGET_ARCH`, exact `-Clinker=...`, and (when offline vendoring is
/// enabled) a private empty `CARGO_HOME`.
fn build_cargo_command(
    tc: &ResolvedToolchain,
    cache_dir: &Path,
    work_dir: &Path,
    project_dir: &Path,
    target_dir: &Path,
    src_file: &Path,
    offline: bool,
) -> Result<Command> {
    let mut cmd = match &tc.mode {
        ToolchainMode::Direct { cargo, .. } => Command::new(cargo),
        ToolchainMode::Rustup { toolchain } => {
            let mut c = Command::new("rustup");
            c.args(["run", toolchain, "cargo"]);
            c
        }
    };

    cmd.args([
        "build",
        "--locked",
        "--release",
        "--manifest-path",
    ])
    .arg(project_dir.join("Cargo.toml"))
    .args([
        "--config",
        "build.rustc-wrapper=\"\"",
        "--config",
        "build.rustc-workspace-wrapper=\"\"",
        "-Z",
        "build-std=core",
        "--target",
        BPF_TARGET,
        "--bin",
        INLINE_BIN,
        "--target-dir",
    ])
    .arg(target_dir);
    let force_offline = tc.vendor_dir.is_some() || offline;
    if force_offline {
        cmd.arg("--offline");
    }

    // Isolate the build from all ambient host variables (RUSTFLAGS,
    // CARGO_BUILD_*, RUSTC_WRAPPER, AYA_BPF_TARGET_ARCH, proxies, etc.).
    cmd.env_clear();
    cmd.current_dir(project_dir);

    for var in ["HOME", "USER", "TMPDIR"] {
        if let Some(val) = env::var_os(var).filter(|v| !v.is_empty()) {
            cmd.env(var, val);
        }
    }
    if matches!(tc.mode, ToolchainMode::Rustup { .. })
        && let Some(val) = env::var_os("RUSTUP_HOME").filter(|v| !v.is_empty())
    {
        cmd.env("RUSTUP_HOME", val);
    }
    if tc.vendor_dir.is_some() {
        // Private empty CARGO_HOME prevents user ~/.cargo/config.toml or
        // ~/.cargo/registry from influencing offline vendored builds.
        let isolated_cargo_home = work_dir.join("cargo-home");
        fs::create_dir_all(&isolated_cargo_home)
            .with_context(|| format!("creating {}", isolated_cargo_home.display()))?;
        cmd.env("CARGO_HOME", &isolated_cargo_home);
    } else if let Some(val) = env::var_os("CARGO_HOME").filter(|v| !v.is_empty()) {
        cmd.env("CARGO_HOME", val);
    }
    if force_offline {
        cmd.env("CARGO_NET_OFFLINE", "true");
    }

    if let ToolchainMode::Direct { rustc, .. } = &tc.mode {
        cmd.env("RUSTC", rustc);
    }

    let mut rustflags = vec![
        format!("-Clinker={}", tc.bpf_linker.display()),
        format!("--remap-path-prefix={}=/falsim-bpf", cache_dir.display()),
        format!("--remap-path-prefix={}=/falsim-bpf-work", work_dir.display()),
    ];
    if let Some(ref vdir) = tc.vendor_dir {
        rustflags.push(format!(
            "--remap-path-prefix={}=/falsim-bpf-vendor",
            vdir.display()
        ));
        if let Ok(canon) = fs::canonicalize(vdir)
            && canon != *vdir
        {
            rustflags.push(format!(
                "--remap-path-prefix={}=/falsim-bpf-vendor",
                canon.display()
            ));
        }
    }
    let sysroot_root = tc.sysroot_lib.parent().unwrap_or(&tc.sysroot_lib);
    rustflags.push(format!(
        "--remap-path-prefix={}=/rustc-sysroot",
        sysroot_root.display()
    ));
    if let Ok(canon) = fs::canonicalize(sysroot_root)
        && canon != sysroot_root
    {
        rustflags.push(format!(
            "--remap-path-prefix={}=/rustc-sysroot",
            canon.display()
        ));
    }
    let encoded_rustflags = rustflags.join("\x1f");

    cmd.env("FALSIM_INLINE_MODULE", src_file)
        .env("AYA_BPF_TARGET_ARCH", &tc.target_arch)
        .env("CARGO_ENCODED_RUSTFLAGS", encoded_rustflags)
        .env("SOURCE_DATE_EPOCH", "0");

    match &tc.mode {
        ToolchainMode::Direct { .. } => apply_isolated_lib_path(&mut cmd, &tc.sysroot_lib),
        ToolchainMode::Rustup { .. } => apply_lib_path(&mut cmd, &tc.sysroot_lib),
    }

    let mut path_dirs: Vec<&Path> = Vec::new();
    if let Some(dir) = tc.bpf_linker.parent() {
        path_dirs.push(dir);
    }
    if let ToolchainMode::Direct { cargo, .. } = &tc.mode
        && let Some(dir) = cargo.parent()
    {
        path_dirs.push(dir);
    }
    if let Some(joined) = joined_path_with_prefix(&path_dirs) {
        cmd.env("PATH", joined);
    }

    Ok(cmd)
}

/// Compiles a self-contained Aya Rust eBPF module into deterministic BPF ELF64
/// bytes, reusing cached outputs in `cache_dir` by content hash.
pub fn compile_rust_source(source: &str, cache_dir: &Path) -> Result<Vec<u8>> {
    validate_rust_source(source)?;

    let cache_dir = resolve_abs_path(cache_dir.to_path_buf())?;
    let tc = resolve_toolchain()?;
    let key = compute_cache_key(source, &tc.fingerprint, &tc.target_arch);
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

    let work_dir = IsolatedWorkDir::create()?;
    let project_dir = work_dir.path().join("project");
    let target_dir = cache_dir.join("target");
    materialize_template_project(&project_dir, tc.vendor_dir.as_deref())?;

    // Use a constant filename inside the remapped work directory so `file!()`
    // is independent of cache keys, cache paths, and linker installation paths.
    let src_file = project_dir.join("src/user_module.rs");
    write_if_changed(&src_file, source)?;

    let mut cmd = build_cargo_command(
        &tc,
        &cache_dir,
        work_dir.path(),
        &project_dir,
        &target_dir,
        &src_file,
        is_offline(),
    )?;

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
    fn cache_key_is_deterministic_and_sensitive_to_source_fingerprint_and_arch() {
        let k1 = compute_cache_key("mod a {}", "rustc 1.101", "x86_64");
        let k2 = compute_cache_key("mod a {}", "rustc 1.101", "x86_64");
        let k3 = compute_cache_key("mod b {}", "rustc 1.101", "x86_64");
        let k4 = compute_cache_key("mod a {}", "rustc 1.102", "x86_64");
        let k5 = compute_cache_key("mod a {}", "rustc 1.101", "aarch64");
        assert_eq!(k1, k2);
        assert_ne!(k1, k3);
        assert_ne!(k1, k4);
        assert_ne!(k1, k5);
        // Ensure the v2 format tag does not collide with pre-upgrade v1 cache keys.
        let mut h = blake3::Hasher::new();
        h.update(b"falsim-rust-ebpf-v1\0");
        for piece in [
            "x86_64",
            "rustc 1.101",
            TEMPLATE_CARGO_TOML,
            TEMPLATE_CARGO_LOCK,
            TEMPLATE_INLINE_RS,
            TEMPLATE_FALSIM_EBPF_TOML,
            TEMPLATE_FALSIM_EBPF_LIB,
            "mod a {}",
        ] {
            h.update(&(piece.len() as u64).to_le_bytes());
            h.update(piece.as_bytes());
        }
        assert_ne!(k1, h.finalize().to_hex().to_string());
    }

    #[test]
    fn explicit_invalid_vendor_dir_fails_closed() {
        let bogus = env::temp_dir().join(format!(
            "falsim-nonexistent-vendor-{}",
            std::process::id()
        ));
        let err = find_vendor_dir_from(Some(bogus.into_os_string()), None)
            .expect_err("invalid explicit FALSIM_BPF_VENDOR_DIR must fail closed");
        assert!(
            format!("{err:#}").contains("FALSIM_BPF_VENDOR_DIR"),
            "unexpected error: {err:#}"
        );
    }

    #[test]
    fn bpf_target_arch_validation_accepts_known_and_rejects_unknown() {
        assert_eq!(
            resolve_bpf_target_arch_from(Some("x86_64".into())).unwrap(),
            "x86_64"
        );
        assert_eq!(
            resolve_bpf_target_arch_from(Some("aarch64".into())).unwrap(),
            "aarch64"
        );
        assert_eq!(
            resolve_bpf_target_arch_from(None).unwrap(),
            env::consts::ARCH
        );
        assert!(resolve_bpf_target_arch_from(Some("mips64".into())).is_err());
    }

    #[test]
    fn build_command_isolates_env_and_pins_arch_and_exact_linker() {
        let tmp = env::temp_dir().join(format!(
            "falsim-ebpf-cmd-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&tmp);
        let vendor = tmp.join("vendor");
        fs::create_dir_all(&vendor).unwrap();
        let tc = ResolvedToolchain {
            mode: ToolchainMode::Direct {
                cargo: PathBuf::from("/opt/bpf/bin/cargo"),
                rustc: PathBuf::from("/opt/bpf/bin/rustc"),
            },
            sysroot_lib: PathBuf::from("/opt/bpf/lib"),
            bpf_linker: PathBuf::from("/opt/custom-linker/my-bpf-linker"),
            vendor_dir: Some(vendor.clone()),
            target_arch: "aarch64".into(),
            fingerprint: "fp".into(),
        };
        let work = IsolatedWorkDir::create().unwrap();
        assert!(
            !has_ancestor_cargo_config(work.path()),
            "isolated work dir must have no ancestor .cargo/config.toml"
        );
        // Simulate a poisoned ancestor .cargo/config.toml reached through a
        // symlinked temp root (e.g. symlinked TMPDIR -> tree with [env]).
        let poisoned_root = tmp.join("fake-home");
        fs::create_dir_all(poisoned_root.join(".cargo")).unwrap();
        fs::write(
            poisoned_root.join(".cargo/config.toml"),
            "[build]\nrustc-wrapper = \"/nonexistent/wrapper\"\n\
             [env]\nFALSIM_INLINE_MODULE = { value = \"/nonexistent/poison.rs\", force = true }\n",
        )
        .unwrap();
        let poisoned_cache = poisoned_root.join(".local/share/falsim/ebpf");
        fs::create_dir_all(&poisoned_cache).unwrap();
        assert!(has_ancestor_cargo_config(&poisoned_cache));

        #[cfg(unix)]
        {
            let symlink_parent = tmp.join("clean-symlink-parent");
            let clean_fallback = tmp.join("clean-fallback");
            fs::create_dir_all(&symlink_parent).unwrap();
            fs::create_dir_all(&clean_fallback).unwrap();
            let symlink_tmp = symlink_parent.join("tmpdir-link");
            std::os::unix::fs::symlink(&poisoned_cache, &symlink_tmp).unwrap();
            assert!(
                has_ancestor_cargo_config(&symlink_tmp),
                "physical ancestor config behind symlink must be detected"
            );
            let picked =
                IsolatedWorkDir::create_from(vec![symlink_tmp, clean_fallback.clone()]).unwrap();
            assert!(
                picked.path().starts_with(fs::canonicalize(&clean_fallback).unwrap()),
                "must skip symlinked poisoned temp root and pick clean fallback, got {}",
                picked.path().display()
            );
        }

        let cmd = build_cargo_command(
            &tc,
            &poisoned_cache,
            work.path(),
            &work.path().join("project"),
            &poisoned_cache.join("target"),
            &poisoned_cache.join("sources/test.rs"),
            false,
        )
        .unwrap();

        let envs: HashMap<String, String> = cmd
            .get_envs()
            .filter_map(|(k, v)| {
                Some((
                    k.to_string_lossy().into_owned(),
                    v?.to_string_lossy().into_owned(),
                ))
            })
            .collect();
        assert_eq!(envs.get("AYA_BPF_TARGET_ARCH").map(String::as_str), Some("aarch64"));
        assert_eq!(envs.get("CARGO_NET_OFFLINE").map(String::as_str), Some("true"));
        assert_eq!(
            envs.get("CARGO_HOME").map(PathBuf::from),
            Some(work.path().join("cargo-home"))
        );
        assert_eq!(
            cmd.get_current_dir(),
            Some(work.path().join("project").as_path())
        );
        let flags = envs.get("CARGO_ENCODED_RUSTFLAGS").expect("rustflags");
        assert!(
            flags.contains("-Clinker=/opt/custom-linker/my-bpf-linker"),
            "exact linker not pinned in CARGO_ENCODED_RUSTFLAGS: {flags}"
        );
        assert!(
            !envs.contains_key("RUSTFLAGS")
                && !envs.contains_key("RUSTC_WRAPPER")
                && !envs.contains_key("RUSTUP_HOME"),
            "ambient rustc/rustup env must not leak in Direct mode: {envs:?}"
        );
        assert!(
            flags.contains(&format!("--remap-path-prefix={}=/falsim-bpf-vendor", vendor.display())),
            "vendor dir not remapped in CARGO_ENCODED_RUSTFLAGS: {flags}"
        );
        assert_eq!(
            envs.get(lib_path_env_key()).map(String::as_str),
            Some("/opt/bpf/lib"),
            "Direct mode must set library path exclusively to sysroot_lib without inheriting host entries"
        );

        // Non-vendored Rustup and unmarked Direct modes must also pass --offline
        // and CARGO_NET_OFFLINE=true whenever FALSIM_OFFLINE is enabled.
        for mode in [
            ToolchainMode::Rustup {
                toolchain: DEFAULT_BPF_TOOLCHAIN.into(),
            },
            ToolchainMode::Direct {
                cargo: PathBuf::from("/opt/bpf/bin/cargo"),
                rustc: PathBuf::from("/opt/bpf/bin/rustc"),
            },
        ] {
            let unvendored = ResolvedToolchain {
                mode,
                sysroot_lib: PathBuf::from("/opt/bpf/lib"),
                bpf_linker: PathBuf::from("/opt/custom-linker/my-bpf-linker"),
                vendor_dir: None,
                target_arch: "x86_64".into(),
                fingerprint: "fp".into(),
            };
            let offline_cmd = build_cargo_command(
                &unvendored,
                &poisoned_cache,
                work.path(),
                &work.path().join("project"),
                &poisoned_cache.join("target"),
                &poisoned_cache.join("sources/test.rs"),
                true,
            )
            .unwrap();
            let args: Vec<String> = offline_cmd
                .get_args()
                .map(|a| a.to_string_lossy().into_owned())
                .collect();
            assert!(
                args.iter().any(|a| a == "--offline"),
                "non-vendored offline mode must pass --offline: {args:?}"
            );
            let offline_envs: HashMap<String, String> = offline_cmd
                .get_envs()
                .filter_map(|(k, v)| {
                    Some((
                        k.to_string_lossy().into_owned(),
                        v?.to_string_lossy().into_owned(),
                    ))
                })
                .collect();
            assert_eq!(
                offline_envs.get("CARGO_NET_OFFLINE").map(String::as_str),
                Some("true"),
                "non-vendored offline mode must set CARGO_NET_OFFLINE=true"
            );
        }
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn resolve_toolchain_dir_accepts_direct_and_archive_wrapper_and_rejects_incomplete() {
        let tmp = env::temp_dir().join(format!(
            "falsim-ebpf-tcdir-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&tmp);

        // 1. Marked unpacked bundle: <dir>/{.falsim-bpf-toolchain,bin/{cargo,rustc,bpf-linker},vendor}
        let direct = tmp.join("direct");
        fs::create_dir_all(direct.join("bin")).unwrap();
        fs::create_dir_all(direct.join("vendor")).unwrap();
        fs::write(direct.join(BUNDLE_MARKER_FILE), "toolchain=test\n").unwrap();
        fs::write(direct.join("bin/cargo"), "").unwrap();
        fs::write(direct.join("bin/rustc"), "").unwrap();
        fs::write(direct.join("bin/bpf-linker"), "").unwrap();

        let resolved = resolve_toolchain_dir(direct.clone()).expect("direct layout");
        assert_eq!(
            resolved,
            ResolvedToolchainDir {
                root: resolve_abs_path(direct.clone()).unwrap(),
                is_bundle: true,
            }
        );
        assert_eq!(
            find_bpf_linker_from(None, Some(&resolved)).unwrap(),
            Some(resolved.root.join("bin/bpf-linker"))
        );
        assert_eq!(
            find_vendor_dir_from(None, Some(&resolved)).unwrap(),
            Some(resolved.root.join("vendor"))
        );

        // 2. Archive wrapper layout: <dir>/falsim-bpf-toolchain/bin/{cargo,rustc,bpf-linker}, vendor
        let wrapped = tmp.join("wrapped");
        let inner = wrapped.join("falsim-bpf-toolchain");
        fs::create_dir_all(inner.join("bin")).unwrap();
        fs::create_dir_all(inner.join("vendor")).unwrap();
        fs::write(inner.join("bin/cargo"), "").unwrap();
        fs::write(inner.join("bin/rustc"), "").unwrap();
        fs::write(inner.join("bin/bpf-linker"), "").unwrap();

        let resolved_wrapped = resolve_toolchain_dir(wrapped).expect("wrapped layout");
        assert_eq!(
            resolved_wrapped,
            ResolvedToolchainDir {
                root: resolve_abs_path(inner).unwrap(),
                is_bundle: true,
            }
        );
        assert_eq!(
            find_bpf_linker_from(None, Some(&resolved_wrapped)).unwrap(),
            Some(resolved_wrapped.root.join("bin/bpf-linker"))
        );
        assert_eq!(
            find_vendor_dir_from(None, Some(&resolved_wrapped)).unwrap(),
            Some(resolved_wrapped.root.join("vendor"))
        );

        // 3. Incomplete wrapped bundle missing bin/bpf-linker or vendor/ must fail closed
        //    rather than falling back to host PATH or online Cargo.
        let truncated_wrapped = tmp.join("truncated-wrapped");
        let truncated_inner = truncated_wrapped.join("falsim-bpf-toolchain");
        fs::create_dir_all(truncated_inner.join("bin")).unwrap();
        fs::write(truncated_inner.join("bin/cargo"), "").unwrap();
        fs::write(truncated_inner.join("bin/rustc"), "").unwrap();

        let resolved_trunc = resolve_toolchain_dir(truncated_wrapped).expect("wrapper resolves");
        assert!(resolved_trunc.is_bundle);
        let err = find_bpf_linker_from(None, Some(&resolved_trunc))
            .expect_err("truncated bundle missing bpf-linker must fail closed");
        assert!(
            format!("{err:#}").contains("missing bin/bpf-linker"),
            "unexpected error: {err:#}"
        );
        let err = find_vendor_dir_from(None, Some(&resolved_trunc))
            .expect_err("truncated bundle missing vendor/ must fail closed");
        assert!(
            format!("{err:#}").contains("missing vendor/"),
            "unexpected error: {err:#}"
        );
        // Explicit overrides still work for a truncated bundle.
        assert_eq!(
            find_bpf_linker_from(
                Some(resolved.root.join("bin/bpf-linker").into_os_string()),
                Some(&resolved_trunc),
            )
            .unwrap(),
            Some(resolved.root.join("bin/bpf-linker"))
        );
        assert_eq!(
            find_vendor_dir_from(
                Some(resolved.root.join("vendor").into_os_string()),
                Some(&resolved_trunc),
            )
            .unwrap(),
            Some(resolved.root.join("vendor"))
        );

        // 4. Unmarked custom direct sysroot preserves separate-tool fallback.
        let custom = tmp.join("custom-sysroot");
        fs::create_dir_all(custom.join("bin")).unwrap();
        fs::write(custom.join("bin/cargo"), "").unwrap();
        fs::write(custom.join("bin/rustc"), "").unwrap();
        let resolved_custom = resolve_toolchain_dir(custom).expect("custom sysroot");
        assert!(!resolved_custom.is_bundle);
        assert!(find_vendor_dir_from(None, Some(&resolved_custom)).is_ok());

        // 5. Incomplete dir (missing bin/rustc) must fail closed.
        let incomplete = tmp.join("incomplete");
        fs::create_dir_all(incomplete.join("bin")).unwrap();
        fs::write(incomplete.join("bin/cargo"), "").unwrap();
        let err = resolve_toolchain_dir(incomplete).expect_err("incomplete dir must fail");
        assert!(
            format!("{err:#}").contains("FALSIM_BPF_TOOLCHAIN_DIR"),
            "unexpected error: {err:#}"
        );

        // 6. Invalid explicit FALSIM_BPF_LINKER must fail closed even when bundle has one.
        let bogus_linker = tmp.join("nonexistent-bpf-linker");
        let err = find_bpf_linker_from(Some(bogus_linker.into_os_string()), Some(&resolved))
            .expect_err("invalid explicit FALSIM_BPF_LINKER must fail closed");
        assert!(
            format!("{err:#}").contains("FALSIM_BPF_LINKER"),
            "unexpected error: {err:#}"
        );

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn toolchain_selection_respects_explicit_dir_rustup_offline_and_autofetch() {
        use std::collections::BTreeMap;
        use std::io::{BufRead, BufReader, Write};
        use std::net::TcpListener;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        use flate2::Compression;
        use flate2::write::GzEncoder;
        use sha2::{Digest, Sha256};

        fn hex(bytes: &[u8]) -> String {
            Sha256::digest(bytes)
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect()
        }

        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        {
            let mut tb = tar::Builder::new(&mut gz);
            for (path, is_dir, data) in [
                ("falsim-bpf-toolchain", true, b"".as_slice()),
                ("falsim-bpf-toolchain/.falsim-bpf-toolchain", false, b"toolchain=test\n".as_slice()),
                ("falsim-bpf-toolchain/bin", true, b"".as_slice()),
                ("falsim-bpf-toolchain/bin/cargo", false, b"#!/bin/sh\n".as_slice()),
                ("falsim-bpf-toolchain/bin/rustc", false, b"#!/bin/sh\n".as_slice()),
                ("falsim-bpf-toolchain/bin/bpf-linker", false, b"#!/bin/sh\n".as_slice()),
                ("falsim-bpf-toolchain/vendor", true, b"".as_slice()),
            ] {
                let mut hdr = tar::Header::new_gnu();
                hdr.set_entry_type(if is_dir {
                    tar::EntryType::Directory
                } else {
                    tar::EntryType::Regular
                });
                hdr.set_mode(0o755);
                hdr.set_size(data.len() as u64);
                hdr.set_cksum();
                tb.append_data(&mut hdr, Path::new(path), data).unwrap();
            }
            tb.finish().unwrap();
        }
        let tar_bytes = gz.finish().unwrap();
        let tar_sha = hex(&tar_bytes);
        let commit = "dddddddddddddddddddddddddddddddddddddddd";
        let manifest = serde_json::json!({
            "schema_version": 1,
            "mode": "release",
            "tag": "v0.11.2",
            "version": "0.11.2",
            "commit": commit,
            "short_commit": &commit[..12],
            "assets": {
                "falsim-bpf-toolchain-linux-amd64.tar.gz": {
                    "sha256": tar_sha,
                    "size": tar_bytes.len(),
                }
            }
        });
        let sums = format!("{tar_sha}  falsim-bpf-toolchain-linux-amd64.tar.gz\n");
        let mut routes: BTreeMap<String, Vec<u8>> = BTreeMap::new();
        routes.insert(
            "/v0.11.2/manifest.json".into(),
            serde_json::to_vec(&manifest).unwrap(),
        );
        routes.insert("/v0.11.2/SHA256SUMS".into(), sums.into_bytes());
        routes.insert(
            "/v0.11.2/falsim-bpf-toolchain-linux-amd64.tar.gz".into(),
            tar_bytes,
        );

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let hits = Arc::new(AtomicUsize::new(0));
        let stop_bg = Arc::clone(&stop);
        let hits_bg = Arc::clone(&hits);
        let bg = std::thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let mut reader = BufReader::new(stream.try_clone().unwrap());
                        let mut line = String::new();
                        if reader.read_line(&mut line).is_err() {
                            continue;
                        }
                        loop {
                            let mut hdr = String::new();
                            match reader.read_line(&mut hdr) {
                                Ok(0) | Err(_) => break,
                                Ok(_) if hdr == "\r\n" || hdr == "\n" => break,
                                Ok(_) => {}
                            }
                        }
                        let path = line.split_whitespace().nth(1).unwrap_or("/");
                        hits_bg.fetch_add(1, Ordering::Relaxed);
                        let (status, body) = match routes.get(path) {
                            Some(b) => (200, b.as_slice()),
                            None => (404, b"missing".as_slice()),
                        };
                        let resp = format!(
                            "HTTP/1.1 {status} OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len()
                        );
                        let _ = stream.write_all(resp.as_bytes());
                        let _ = stream.write_all(body);
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(std::time::Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        let tmp = tempfile::tempdir().unwrap();
        let explicit_dir = tmp.path().join("explicit-tc");
        fs::create_dir_all(explicit_dir.join("bin")).unwrap();
        fs::write(explicit_dir.join("bin/cargo"), "").unwrap();
        fs::write(explicit_dir.join("bin/rustc"), "").unwrap();
        let cache_dir = tmp.path().join("cache");
        let base_url = format!("http://{addr}");

        // 1. Explicit FALSIM_BPF_TOOLCHAIN_DIR never touches network.
        let sel = select_toolchain_source_with(
            Some(explicit_dir.clone().into_os_string()),
            None,
            None,
            None,
            None,
            Ok(HostPlatform::LinuxX86_64),
            "0.11.2",
            Some(&commit[..12]),
            || FetchConfig::for_test(cache_dir.clone(), &base_url, false),
            |_, _| None,
        )
        .unwrap();
        assert!(matches!(sel, ToolchainSelection::Direct(_)));
        assert_eq!(hits.load(Ordering::Relaxed), 0);

        // 2. Local rustup + bpf-linker available never touches network.
        let fake_linker = tmp.path().join("bpf-linker");
        fs::write(&fake_linker, "").unwrap();
        let sel = select_toolchain_source_with(
            None,
            None,
            None,
            Some(fake_linker.clone().into_os_string()),
            None,
            Ok(HostPlatform::LinuxX86_64),
            "0.11.2",
            Some(&commit[..12]),
            || FetchConfig::for_test(cache_dir.clone(), &base_url, false),
            |_, _| {
                Some(LocalRustupProbe {
                    sysroot_lib: tmp.path().join("lib"),
                    rustc_version: "rustc test".into(),
                    linker_version: "bpf-linker test".into(),
                })
            },
        )
        .unwrap();
        assert!(matches!(sel, ToolchainSelection::Rustup { .. }));
        assert_eq!(hits.load(Ordering::Relaxed), 0);

        // 3. Offline cold cache fails loudly without hitting network.
        let err = select_toolchain_source_with(
            None,
            None,
            None,
            None,
            None,
            Ok(HostPlatform::LinuxX86_64),
            "0.11.2",
            Some(&commit[..12]),
            || FetchConfig::for_test(cache_dir.clone(), &base_url, true),
            |_, _| None,
        )
        .unwrap_err();
        assert!(format!("{err:#}").contains("FALSIM_OFFLINE"));
        assert_eq!(hits.load(Ordering::Relaxed), 0);

        // 4. Online auto-fetch downloads, verifies, extracts, and returns Direct bundle.
        let sel = select_toolchain_source_with(
            None,
            None,
            None,
            None,
            None,
            Ok(HostPlatform::LinuxX86_64),
            "0.11.2",
            Some(&commit[..12]),
            || FetchConfig::for_test(cache_dir.clone(), &base_url, false),
            |_, _| None,
        )
        .unwrap();
        let ToolchainSelection::Direct(dir) = sel else {
            panic!("expected Direct bundle after auto-fetch");
        };
        assert!(dir.is_bundle);
        assert!(dir.root.join("bin/bpf-linker").is_file());
        assert!(dir.root.join("vendor").is_dir());
        let after_first = hits.load(Ordering::Relaxed);
        assert_eq!(after_first, 3);

        // 5. Warm cache hit makes zero HTTP requests.
        let sel2 = select_toolchain_source_with(
            None,
            None,
            None,
            None,
            None,
            Ok(HostPlatform::LinuxX86_64),
            "0.11.2",
            Some(&commit[..12]),
            || FetchConfig::for_test(cache_dir.clone(), &base_url, false),
            |_, _| None,
        )
        .unwrap();
        assert!(matches!(sel2, ToolchainSelection::Direct(_)));
        assert_eq!(hits.load(Ordering::Relaxed), after_first);

        stop.store(true, Ordering::Relaxed);
        let _ = bg.join();
    }

    #[test]
    fn validate_elf_hooks_accepts_aya_uprobes_and_rejects_unsupported_forms() {
        let make_elf = |sec_name: &str| {
            let mut shstrtab = vec![0u8];
            let sec_name_off = shstrtab.len() as u32;
            shstrtab.extend_from_slice(sec_name.as_bytes());
            shstrtab.push(0);
            let shstr_name_off = shstrtab.len() as u32;
            shstrtab.extend_from_slice(b".shstrtab\0");

            let code = [0x95u8, 0, 0, 0, 0, 0, 0, 0]; // BPF_EXIT
            let code_off = 64u64;
            let shstr_off = code_off + code.len() as u64;
            let shoff = (shstr_off + shstrtab.len() as u64 + 7) & !7;
            let mut buf = vec![0u8; shoff as usize + 3 * 64];

            buf[0..4].copy_from_slice(b"\x7fELF");
            buf[4] = 2; // ELFCLASS64
            buf[5] = 1; // ELFDATA2LSB
            buf[16..18].copy_from_slice(&1u16.to_le_bytes()); // ET_REL
            buf[18..20].copy_from_slice(&247u16.to_le_bytes()); // EM_BPF
            buf[40..48].copy_from_slice(&shoff.to_le_bytes());
            buf[58..60].copy_from_slice(&64u16.to_le_bytes());
            buf[60..62].copy_from_slice(&3u16.to_le_bytes());
            buf[62..64].copy_from_slice(&2u16.to_le_bytes());

            buf[code_off as usize..code_off as usize + code.len()].copy_from_slice(&code);
            buf[shstr_off as usize..shstr_off as usize + shstrtab.len()].copy_from_slice(&shstrtab);

            let s1 = shoff as usize + 64;
            buf[s1..s1 + 4].copy_from_slice(&sec_name_off.to_le_bytes());
            buf[s1 + 4..s1 + 8].copy_from_slice(&1u32.to_le_bytes()); // SHT_PROGBITS
            buf[s1 + 8..s1 + 16].copy_from_slice(&0x4u64.to_le_bytes()); // SHF_EXECINSTR
            buf[s1 + 24..s1 + 32].copy_from_slice(&code_off.to_le_bytes());
            buf[s1 + 32..s1 + 40].copy_from_slice(&(code.len() as u64).to_le_bytes());

            let s2 = shoff as usize + 128;
            buf[s2..s2 + 4].copy_from_slice(&shstr_name_off.to_le_bytes());
            buf[s2 + 4..s2 + 8].copy_from_slice(&3u32.to_le_bytes()); // SHT_STRTAB
            buf[s2 + 24..s2 + 32].copy_from_slice(&shstr_off.to_le_bytes());
            buf[s2 + 32..s2 + 40].copy_from_slice(&(shstrtab.len() as u64).to_le_bytes());
            buf
        };

        // Aya 0.4 emits single-slash `uprobe/usr/bin/app:foo`; declarative/libbpf emits double-slash.
        assert!(validate_compiled_aya_elf(&make_elf("uprobe/usr/bin/app:foo")).is_ok());
        assert!(validate_compiled_aya_elf(&make_elf("uprobe//usr/bin/app:foo")).is_ok());
        assert!(validate_compiled_aya_elf(&make_elf("uretprobe/usr/bin/app:bar")).is_ok());
        assert!(
            validate_compiled_aya_elf(&make_elf(
                "uprobe/usr/bin/gh:os.doInRoot[go.shape.struct {}]"
            ))
            .is_ok()
        );
        assert!(
            validate_compiled_aya_elf(&make_elf("uprobe/usr/lib/libsqlite3.so.0:sqlite3_close*"))
                .is_ok()
        );
        assert!(
            validate_compiled_aya_elf(&make_elf("uprobe/usr/local/bin/etcd:*.(*EtcdServer).*"))
                .is_ok()
        );
        // Empty path (`uprobe/:sym`) targets the node's own spawned executable.
        assert!(validate_compiled_aya_elf(&make_elf("uprobe/:main.main")).is_ok());
        assert!(validate_compiled_aya_elf(&make_elf("uretprobe/:handle_req")).is_ok());

        // Bare, sleepable, multi, relative, slashes-only, and missing-symbol forms must be rejected.
        for bad in [
            "uprobe",
            "uprobe.s/usr/bin/app:foo",
            "uprobe.multi/usr/bin/app:foo",
            "uprobe/./app:foo",
            "uprobe/usr/bin/app:",
            "uprobe//:foo",
        ] {
            assert!(
                validate_compiled_aya_elf(&make_elf(bad)).is_err(),
                "expected {bad:?} to be rejected"
            );
        }
    }
}
