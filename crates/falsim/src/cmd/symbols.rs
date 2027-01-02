//! Inspect uprobe-attachable ELF64 function symbols in a local binary,
//! shared library, or OCI/Docker image using the same `.symtab` / `.dynsym` /
//! Go `.gopclntab` scanner and glob matcher as `falsim-init`.

use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};

use anyhow::{Context, Result, bail};
use clap::Args;
use falsim_core::Home;
use falsim_core::oci::{default_guest_arch, resolve_oci_image};
use falsim_init::symbols::{MatchLimits, list_elf_symbols};
use serde_json::json;

const DUMP_EROFS: &str = "dump.erofs";
const ELF_MAGIC: [u8; 4] = [0x7f, b'E', b'L', b'F'];

#[derive(Args)]
pub(crate) struct SymbolsArgs {
    /// Local ELF64 binary/library path, or (with `--image`) an optional binary
    /// path inside the image or glob pattern.
    #[arg(value_name = "TARGET")]
    pub(crate) target: Option<String>,
    /// Optional glob or exact symbol name filter (defaults to `*`). Supports
    /// `*` and `?` wildcards while keeping Go pointer receivers like
    /// `(*EtcdServer)` literal.
    #[arg(value_name = "PATTERN")]
    pub(crate) pattern: Option<String>,
    /// Inspect an ELF binary or shared library inside an OCI/Docker image
    /// instead of a host path.
    #[arg(long, value_name = "REF")]
    pub(crate) image: Option<String>,
    /// Path to the binary or shared library inside `--image` (defaults to the
    /// image's `ENTRYPOINT` or `CMD[0]`).
    #[arg(long, value_name = "PATH", requires = "image")]
    pub(crate) binary: Option<String>,
    /// Maximum number of matching symbols to print (`0` prints all matches).
    #[arg(long, default_value_t = 100)]
    pub(crate) limit: usize,
    /// Emit structured JSON (`matches`, `total`, `truncated`, `stats`).
    #[arg(long)]
    pub(crate) json: bool,
}

impl SymbolsArgs {
    pub(crate) fn needs_home(&self) -> bool {
        self.image.is_some()
    }
}

pub(crate) fn run(home: Option<&Home>, args: SymbolsArgs) -> Result<ExitCode> {
    let _temp_dir;
    let (display_target, elf_path, pattern) = if let Some(image_ref) = args.image {
        let home = home.context("missing Falsim home for --image")?;
        let (binary_override, pattern) = resolve_image_cli_args(
            args.binary.as_deref(),
            args.target.as_deref(),
            args.pattern.as_deref(),
        );
        let cwd = std::env::current_dir().context("reading current directory")?;
        let resolved = resolve_oci_image(home, &image_ref, &cwd, default_guest_arch())
            .with_context(|| format!("resolving OCI image {image_ref:?}"))?;

        let mut layers: Vec<PathBuf> = Vec::with_capacity(1 + resolved.layers.len());
        layers.push(resolved.image_path.clone());
        for layer in &resolved.layers {
            layers.push(layer.path.clone());
        }

        let candidates = candidate_paths_in_image(binary_override, &resolved.config)?;
        let temp = tempfile::tempdir().context("creating temporary extraction directory")?;
        let extracted = temp.path().join("target.elf");
        let mut found_path: Option<String> = None;
        for candidate in &candidates {
            if let Some(resolved_inside) =
                extract_elf_from_layers(&layers, candidate, &extracted)
            {
                found_path = Some(resolved_inside);
                break;
            }
        }
        let Some(inside_path) = found_path else {
            bail!(
                "could not find ELF binary in image {image_ref:?} (tried: {})",
                candidates.join(", ")
            );
        };
        _temp_dir = Some(temp);
        (format!("{image_ref}:{inside_path}"), extracted, pattern)
    } else {
        let Some(target) = args.target else {
            bail!("expected a local ELF path or `--image <REF>`");
        };
        let pattern = args.pattern.unwrap_or_else(|| "*".to_string());
        _temp_dir = None;
        (target.clone(), PathBuf::from(target), pattern)
    };

    let (matches, stats) = list_elf_symbols(&elf_path, &pattern, MatchLimits::host())
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    let total = matches.len();
    let shown = if args.limit == 0 || total <= args.limit {
        &matches[..]
    } else {
        &matches[..args.limit]
    };
    let truncated = shown.len() < total;

    if args.json {
        let payload = json!({
            "target": display_target,
            "pattern": pattern,
            "total": total,
            "truncated": truncated,
            "stats": stats,
            "matches": shown,
        });
        println!("{}", serde_json::to_string_pretty(&payload)?);
    } else {
        for sym in shown {
            println!(
                "{:#010x}  {:10}  {}",
                sym.offset,
                sym.source.as_str(),
                sym.name
            );
        }
        if truncated {
            eprintln!(
                "showing {} of {total} matches for {pattern:?} in {display_target} (use --limit 0 for all; scanned .symtab={}, .dynsym={}, .gopclntab={})",
                shown.len(),
                stats.symtab,
                stats.dynsym,
                stats.gopclntab
            );
        } else {
            eprintln!(
                "{total} matches for {pattern:?} in {display_target} (scanned .symtab={}, .dynsym={}, .gopclntab={})",
                stats.symtab, stats.dynsym, stats.gopclntab
            );
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn resolve_image_cli_args<'a>(
    binary: Option<&'a str>,
    target: Option<&'a str>,
    pattern: Option<&'a str>,
) -> (Option<&'a str>, String) {
    if let Some(bin) = binary {
        let pat = target.or(pattern).unwrap_or("*").to_string();
        return (Some(bin), pat);
    }
    match (target, pattern) {
        (Some(bin), Some(pat)) => (Some(bin), pat.to_string()),
        (Some(tok), None) if tok.starts_with('/') => (Some(tok), "*".to_string()),
        (Some(pat), None) => (None, pat.to_string()),
        (None, Some(pat)) => (None, pat.to_string()),
        (None, None) => (None, "*".to_string()),
    }
}

fn candidate_paths_in_image(
    explicit: Option<&str>,
    cfg: &falsim_core::oci::OciImageConfig,
) -> Result<Vec<String>> {
    let raw = if let Some(bin) = explicit {
        bin.to_string()
    } else if let Some(first) = cfg.entrypoint.first().or_else(|| cfg.cmd.first()) {
        first.clone()
    } else {
        bail!("image defines neither ENTRYPOINT nor CMD; specify --binary <PATH>");
    };
    if raw.starts_with('/') {
        return Ok(vec![raw]);
    }
    let path_env = cfg
        .env
        .iter()
        .find_map(|entry| entry.strip_prefix("PATH="))
        .unwrap_or("/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin");
    let mut out = Vec::new();
    for dir in path_env.split(':').filter(|d| !d.is_empty()) {
        let joined = format!("{}/{}", dir.trim_end_matches('/'), raw);
        if !out.contains(&joined) {
            out.push(joined);
        }
    }
    Ok(out)
}

enum ErofsEntry {
    Regular(u64),
    Symlink(String),
}

fn inspect_erofs_entry(image: &Path, inside: &str) -> Option<ErofsEntry> {
    let inode = Command::new(DUMP_EROFS)
        .arg(format!("--path={inside}"))
        .arg(image)
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !inode.status.success() {
        return None;
    }
    let info = String::from_utf8_lossy(&inode.stdout);
    let line = info.lines().find_map(|l| l.trim().strip_prefix("Size:"))?;
    let trimmed = line.trim_end();
    let size: u64 = trimmed.split_whitespace().next()?.parse().ok()?;
    if trimmed.ends_with("regular file") {
        return Some(ErofsEntry::Regular(size));
    }
    if trimmed.ends_with("symlink file") {
        let out = Command::new(DUMP_EROFS)
            .arg(format!("--path={inside}"))
            .arg("--cat")
            .arg(image)
            .stderr(Stdio::null())
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        let target = String::from_utf8(out.stdout).ok()?;
        let target = target.trim_end_matches('\0').trim_end_matches('\n');
        if !target.is_empty() {
            return Some(ErofsEntry::Symlink(target.to_string()));
        }
    }
    None
}

fn normalize_guest_path(raw: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for seg in raw.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            s => parts.push(s),
        }
    }
    format!("/{}", parts.join("/"))
}

fn extract_elf_from_layers(layers: &[PathBuf], start: &str, to: &Path) -> Option<String> {
    let mut current = normalize_guest_path(start);
    for _ in 0..40 {
        let mut found_symlink: Option<String> = None;
        for layer in layers {
            match inspect_erofs_entry(layer, &current) {
                Some(ErofsEntry::Regular(size)) => {
                    if extract_regular_elf_from_erofs(layer, &current, size, to) {
                        return Some(current);
                    }
                    return None;
                }
                Some(ErofsEntry::Symlink(target)) => {
                    found_symlink = Some(target);
                    break;
                }
                None => {}
            }
        }
        let target = found_symlink?;
        current = if target.starts_with('/') {
            normalize_guest_path(&target)
        } else {
            let parent = current
                .rsplit_once('/')
                .map(|(dir, _)| dir)
                .unwrap_or("");
            normalize_guest_path(&format!("{parent}/{target}"))
        };
    }
    None
}

fn extract_regular_elf_from_erofs(image: &Path, inside: &str, size: u64, to: &Path) -> bool {
    let Ok(mut cat) = Command::new(DUMP_EROFS)
        .arg(format!("--path={inside}"))
        .arg("--cat")
        .arg(image)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
    else {
        return false;
    };
    let Some(mut stdout) = cat.stdout.take() else {
        let _ = cat.kill();
        let _ = cat.wait();
        return false;
    };
    let mut magic = [0u8; ELF_MAGIC.len()];
    if stdout.read_exact(&mut magic).is_err() || magic != ELF_MAGIC {
        let _ = cat.kill();
        let _ = cat.wait();
        return false;
    }
    let Ok(mut out) = File::create(to) else {
        let _ = cat.kill();
        let _ = cat.wait();
        return false;
    };
    if std::io::Write::write_all(&mut out, &magic).is_err()
        || std::io::copy(&mut stdout, &mut out).is_err()
    {
        let _ = cat.kill();
        let _ = cat.wait();
        return false;
    }
    let Ok(status) = cat.wait() else {
        return false;
    };
    status.success() && std::fs::metadata(to).is_ok_and(|m| m.len() == size)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn image_cli_arg_disambiguation() {
        assert_eq!(
            resolve_image_cli_args(None, Some("*WAL*"), None),
            (None, "*WAL*".to_string())
        );
        assert_eq!(
            resolve_image_cli_args(None, Some("/usr/lib/libsqlite3.so.0"), None),
            (Some("/usr/lib/libsqlite3.so.0"), "*".to_string())
        );
        assert_eq!(
            resolve_image_cli_args(None, Some("/usr/lib/libsqlite3.so.0"), Some("sqlite3_*")),
            (Some("/usr/lib/libsqlite3.so.0"), "sqlite3_*".to_string())
        );
        assert_eq!(
            resolve_image_cli_args(Some("/usr/local/bin/etcd"), Some("*Save*"), None),
            (Some("/usr/local/bin/etcd"), "*Save*".to_string())
        );
    }
}
