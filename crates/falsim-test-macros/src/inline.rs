//! Validation and dual-mode preparation (`RustSource` default, `Object` eager)
//! for `#[falsim_test::ebpf]` inline Aya modules.
use std::collections::HashMap;
use std::env;
use std::fs::{self, File};
use std::io::{self, Error};
use std::path::Path;
use std::process::Command;

use object::{Object, ObjectSection, SectionKind, read::elf::ElfFile64};
use proc_macro2::{TokenStream, TokenTree};
use quote::ToTokens;
use syn::parse::{Parse, ParseStream};
use syn::{Expr, Item, Lit, LitStr, Meta, Token, bracketed};

const SDK: &str = concat!(env!("OUT_DIR"), "/sdk");
const TARGET: &str = "bpfel-unknown-none";
const BIN: &str = "falsim-inline";
const MAX_COMM_LEN: usize = 15;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum CompileMode {
    /// Emit `EbpfSpec::RustSource` (hermetic; Falsim host / Hotbed L0 compiles).
    Source,
    /// Compile eagerly during macro expansion and emit `EbpfSpec::Object`.
    Eager,
}

#[derive(Debug, Default)]
pub(super) struct EbpfArgs {
    pub(super) track_procs: Vec<String>,
    pub(super) mode: Option<CompileMode>,
}

impl Parse for EbpfArgs {
    fn parse(input: ParseStream<'_>) -> syn::Result<Self> {
        let mut args = Self::default();
        while !input.is_empty() {
            let ident: syn::Ident = input.parse()?;
            match ident.to_string().as_str() {
                "eager" => {
                    if args.mode.replace(CompileMode::Eager).is_some() {
                        return Err(syn::Error::new(
                            ident.span(),
                            "duplicate compile mode attribute",
                        ));
                    }
                }
                "source" => {
                    if args.mode.replace(CompileMode::Source).is_some() {
                        return Err(syn::Error::new(
                            ident.span(),
                            "duplicate compile mode attribute",
                        ));
                    }
                }
                "track_procs" => {
                    input.parse::<Token![=]>()?;
                    let content;
                    bracketed!(content in input);
                    while !content.is_empty() {
                        let lit: LitStr = content.parse()?;
                        let val = lit.value();
                        if val.is_empty() || val.len() > MAX_COMM_LEN || val.contains('\0') {
                            return Err(syn::Error::new(
                                lit.span(),
                                format!(
                                    "track_procs entry {val:?} must be 1..={MAX_COMM_LEN} bytes without NUL"
                                ),
                            ));
                        }
                        if !args.track_procs.contains(&val) {
                            args.track_procs.push(val);
                        }
                        if !content.is_empty() {
                            content.parse::<Token![,]>()?;
                        }
                    }
                }
                "track_proc" => {
                    input.parse::<Token![=]>()?;
                    let lit: LitStr = input.parse()?;
                    let val = lit.value();
                    if val.is_empty() || val.len() > MAX_COMM_LEN || val.contains('\0') {
                        return Err(syn::Error::new(
                            lit.span(),
                            format!(
                                "track_proc entry {val:?} must be 1..={MAX_COMM_LEN} bytes without NUL"
                            ),
                        ));
                    }
                    if !args.track_procs.contains(&val) {
                        args.track_procs.push(val);
                    }
                }
                other => {
                    return Err(syn::Error::new(
                        ident.span(),
                        format!(
                            "unknown #[falsim_test::ebpf] argument {other:?} (supported: track_procs = [...], track_proc = \"...\", eager, source)"
                        ),
                    ));
                }
            }
            if !input.is_empty() {
                input.parse::<Token![,]>()?;
            }
        }
        Ok(args)
    }
}

pub(super) enum PreparedEbpf {
    RustSource(String),
    Object(Vec<u8>),
}

fn resolve_compile_mode(explicit: Option<CompileMode>) -> io::Result<CompileMode> {
    if let Some(m) = explicit {
        return Ok(m);
    }
    match option_env!("FALSIM_EBPF_COMPILE")
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase()
        .as_str()
    {
        "" | "source" => Ok(CompileMode::Source),
        "eager" => Ok(CompileMode::Eager),
        other => Err(Error::other(format!(
            "unknown FALSIM_EBPF_COMPILE value {other:?} (expected \"source\" or \"eager\")"
        ))),
    }
}

// Reject external host inputs even inside another macro, where a syntax-tree
// visitor would stop, plus `#[path = ...]` module file loading attributes.
fn check_inputs(tokens: TokenStream) -> io::Result<()> {
    check_tokens(tokens, false)
}

fn check_tokens(tokens: TokenStream, macro_argument: bool) -> io::Result<()> {
    let mut importing = false;
    let mut tokens = tokens.into_iter().peekable();
    while let Some(token) = tokens.next() {
        match token {
            TokenTree::Punct(p) if p.as_char() == '#' => {
                // Reject `#[path = ...]` / `#![path = ...]`.
                let mut look = tokens.clone();
                if matches!(look.peek(), Some(TokenTree::Punct(q)) if q.as_char() == '!') {
                    look.next();
                }
                if let Some(TokenTree::Group(g)) = look.next()
                    && g.delimiter() == proc_macro2::Delimiter::Bracket
                    && let Some(TokenTree::Ident(attr)) = g.stream().into_iter().next()
                    && attr.to_string().trim_start_matches("r#") == "path"
                {
                    return Err(Error::other(
                        "inline eBPF modules must be self-contained: #[path = ...] is disallowed",
                    ));
                }
            }
            TokenTree::Group(group) => {
                check_tokens(group.stream(), macro_argument || importing)?;
            }
            TokenTree::Ident(name) if name == "use" => importing = true,
            TokenTree::Punct(p) if p.as_char() == ';' => importing = false,
            TokenTree::Ident(name) => {
                // Only a macro name followed by ! and a group can forward
                // identifiers. In particular, skip unary ! and comparisons.
                let args = if matches!(tokens.peek(), Some(TokenTree::Punct(p)) if p.as_char() == '!')
                    && syn::parse2::<syn::Ident>(name.to_token_stream()).is_ok()
                {
                    tokens.next();
                    tokens.next_if(|t| matches!(t, TokenTree::Group(_)))
                } else {
                    None
                };
                if (args.is_some() || importing || macro_argument)
                    && matches!(
                        name.to_string().trim_start_matches("r#"),
                        "env" | "option_env" | "include" | "include_str" | "include_bytes"
                    )
                {
                    return Err(Error::other(format!(
                        "inline eBPF modules must be self-contained: replace {name}! with a literal or a constant defined in the module"
                    )));
                }
                if let Some(TokenTree::Group(args)) = args {
                    check_tokens(args.stream(), true)?;
                }
            }
            _ => {}
        }
    }
    Ok(())
}

/// Validates Aya hook attributes in the AST for deferred `RustSource` mode so
/// unsupported hooks, `sleepable`, and missing targets are caught early while
/// preserving aliased hook attributes (which host ELF validation checks).
fn check_source_hooks(module: &syn::ItemMod) -> io::Result<()> {
    let Some((_, items)) = &module.content else {
        return Err(Error::other("expected an inline eBPF module"));
    };
    let mut found_hook = false;
    let mut has_deferred_hook = false;
    check_items_hooks(items, &mut found_hook, &mut has_deferred_hook)?;
    if !found_hook && !has_deferred_hook {
        return Err(Error::other(
            "inline eBPF module contains no supported #[fentry], #[fexit], or #[raw_tracepoint] hooks",
        ));
    }
    Ok(())
}

fn is_standard_fn_attr(name: &str) -> bool {
    matches!(
        name,
        "allow"
            | "warn"
            | "deny"
            | "forbid"
            | "expect"
            | "cfg"
            | "cfg_attr"
            | "doc"
            | "inline"
            | "cold"
            | "must_use"
            | "deprecated"
            | "track_caller"
            | "target_feature"
            | "no_mangle"
            | "export_name"
            | "link_section"
            | "unsafe"
            | "repr"
    )
}

#[derive(Clone, Debug)]
enum UseAlias {
    /// Re-alias of a name in the same module (`use self::foo as bar;`).
    Local(String),
    /// Import from an external path (e.g. `use aya_ebpf::macros::raw_tracepoint as tracepoint;`).
    External { orig: String, is_aya: bool },
}

fn collect_use_tree_aliases(
    tree: &syn::UseTree,
    prefix: &mut Vec<String>,
    aliases: &mut HashMap<String, UseAlias>,
) {
    match tree {
        syn::UseTree::Path(p) => {
            prefix.push(p.ident.to_string());
            collect_use_tree_aliases(&p.tree, prefix, aliases);
            prefix.pop();
        }
        syn::UseTree::Group(g) => {
            for item in &g.items {
                collect_use_tree_aliases(item, prefix, aliases);
            }
        }
        syn::UseTree::Rename(r) => {
            let local_name = r.rename.to_string();
            let orig = r.ident.to_string();
            let entry = if prefix.is_empty()
                || (prefix.len() == 1 && prefix[0] == "self")
            {
                UseAlias::Local(orig)
            } else {
                UseAlias::External {
                    orig,
                    is_aya: prefix.first().map(String::as_str) == Some("aya_ebpf"),
                }
            };
            aliases.insert(local_name, entry);
        }
        syn::UseTree::Name(_) | syn::UseTree::Glob(_) => {}
    }
}

enum ResolvedAttr {
    Known { name: String, allow_reject: bool },
    Deferred,
}

fn resolve_attr_alias(raw_name: &str, aliases: &HashMap<String, UseAlias>) -> ResolvedAttr {
    let mut cur = raw_name;
    for _ in 0..16 {
        match aliases.get(cur) {
            None => {
                return if cur == raw_name {
                    ResolvedAttr::Known {
                        name: raw_name.to_string(),
                        allow_reject: true,
                    }
                } else {
                    // Local alias target not defined by a `use` item in this
                    // module; defer to host ELF validation rather than guessing.
                    ResolvedAttr::Deferred
                };
            }
            Some(UseAlias::Local(next)) => {
                cur = next.as_str();
            }
            Some(UseAlias::External { orig, is_aya }) => {
                return ResolvedAttr::Known {
                    name: orig.clone(),
                    allow_reject: *is_aya,
                };
            }
        }
    }
    ResolvedAttr::Deferred
}

fn check_items_hooks(
    items: &[Item],
    found_hook: &mut bool,
    has_deferred_hook: &mut bool,
) -> io::Result<()> {
    let mut aliases = HashMap::new();
    let mut prefix = Vec::new();
    for item in items {
        if let Item::Use(u) = item {
            collect_use_tree_aliases(&u.tree, &mut prefix, &mut aliases);
        }
    }

    for item in items {
        match item {
            Item::Fn(func) => {
                for attr in &func.attrs {
                    let Some(seg) = attr.path().segments.last() else {
                        continue;
                    };
                    let raw_name = seg.ident.to_string();
                    let resolved = if attr.path().segments.len() == 1 {
                        resolve_attr_alias(&raw_name, &aliases)
                    } else {
                        let first = attr
                            .path()
                            .segments
                            .first()
                            .map(|s| s.ident.to_string());
                        if first.as_deref() == Some("self") && attr.path().segments.len() == 2 {
                            resolve_attr_alias(&raw_name, &aliases)
                        } else {
                            ResolvedAttr::Known {
                                name: raw_name,
                                allow_reject: true,
                            }
                        }
                    };
                    let (attr_name, allow_reject) = match resolved {
                        ResolvedAttr::Known { name, allow_reject } => (name, allow_reject),
                        ResolvedAttr::Deferred => {
                            *has_deferred_hook = true;
                            continue;
                        }
                    };
                    match attr_name.as_str() {
                        "fentry" | "fexit" => {
                            validate_hook_attr_args(attr, &attr_name, "function")?;
                            *found_hook = true;
                        }
                        "raw_tracepoint" => {
                            validate_hook_attr_args(attr, &attr_name, "tracepoint")?;
                            *found_hook = true;
                        }
                        "uprobe" | "uretprobe" => {
                            validate_uprobe_attr_args(attr, &attr_name)?;
                            *found_hook = true;
                        }
                        "kprobe"
                        | "kretprobe"
                        | "tracepoint"
                        | "xdp"
                        | "classifier"
                        | "socket_filter"
                        | "lsm"
                        | "sk_msg"
                        | "sock_ops"
                        | "sk_skb"
                        | "cgroup_skb"
                        | "cgroup_sock"
                        | "cgroup_sock_addr"
                        | "cgroup_sysctl"
                        | "cgroup_sockopt"
                        | "cgroup_device"
                        | "perf_event"
                        | "btf_tracepoint"
                        | "freplace"
                        | "iter"
                            if allow_reject =>
                        {
                            return Err(Error::other(format!(
                                "unsupported inline eBPF hook #[{attr_name}]: falsim-init supports #[fentry], #[fexit], #[raw_tracepoint], #[uprobe], and #[uretprobe]"
                            )));
                        }
                        other if !is_standard_fn_attr(other) => {
                            // Could be a renamed/aliased Aya hook macro (e.g.
                            // imported via glob or wrapper macro); defer final
                            // hook validation to host ELF inspection.
                            *has_deferred_hook = true;
                        }
                        _ => {}
                    }
                }
            }
            Item::Mod(sub) => {
                if let Some((_, sub_items)) = &sub.content {
                    check_items_hooks(sub_items, found_hook, has_deferred_hook)?;
                }
            }
            Item::Macro(_) => {
                *has_deferred_hook = true;
            }
            _ => {}
        }
    }
    Ok(())
}

fn validate_hook_attr_args(attr: &syn::Attribute, kind: &str, key: &str) -> io::Result<()> {
    let Meta::List(list) = &attr.meta else {
        return Err(Error::other(format!(
            "#[{kind}] requires {key} = \"<target>\""
        )));
    };
    let mut target: Option<String> = None;
    let parsed = list.parse_nested_meta(|meta| {
        if meta.path.is_ident("sleepable") {
            return Err(meta.error(format!(
                "#[{kind}(sleepable)] is unsupported by falsim-init; omit sleepable"
            )));
        }
        if meta.path.is_ident(key) || meta.path.is_ident("name") {
            let value = meta.value()?;
            let expr: Expr = value.parse()?;
            if let Expr::Lit(syn::ExprLit {
                lit: Lit::Str(s), ..
            }) = expr
            {
                target = Some(s.value());
            }
            return Ok(());
        }
        // Ignore other valid Aya attributes (e.g. `name = "..."`).
        if meta.input.peek(Token![=]) {
            let _ = meta.value()?.parse::<Expr>()?;
        }
        Ok(())
    });
    if let Err(err) = parsed {
        return Err(Error::other(err.to_string()));
    }
    match target {
        Some(t) if !t.is_empty() && !t.contains('/') && !t.contains('\0') => Ok(()),
        Some(t) => Err(Error::other(format!(
            "invalid #[{kind}] target {t:?}: must be non-empty without '/' or NUL"
        ))),
        None => Err(Error::other(format!(
            "#[{kind}] must specify {key} = \"<target>\""
        ))),
    }
}

fn validate_uprobe_attr_args(attr: &syn::Attribute, kind: &str) -> io::Result<()> {
    let Meta::List(list) = &attr.meta else {
        return Err(Error::other(format!(
            "#[{kind}] requires path = \"/<binary>\", function = \"<symbol>\""
        )));
    };
    let mut path: Option<String> = None;
    let mut function: Option<String> = None;
    let parsed = list.parse_nested_meta(|meta| {
        if meta.path.is_ident("sleepable") {
            return Err(meta.error(format!(
                "#[{kind}(sleepable)] is unsupported by falsim-init; omit sleepable"
            )));
        }
        if meta.path.is_ident("multi") {
            return Err(meta.error(format!(
                "#[{kind}(multi)] is unsupported by falsim-init; omit multi"
            )));
        }
        if meta.path.is_ident("offset") {
            return Err(meta.error(format!(
                "#[{kind}(offset = ...)] is unsupported by falsim-init; pass function = \"0x<offset>\" or a symbol name"
            )));
        }
        if meta.path.is_ident("path") || meta.path.is_ident("function") {
            let is_path = meta.path.is_ident("path");
            let value = meta.value()?;
            let expr: Expr = value.parse()?;
            if let Expr::Lit(syn::ExprLit {
                lit: Lit::Str(s), ..
            }) = expr
            {
                if is_path {
                    path = Some(s.value());
                } else {
                    function = Some(s.value());
                }
            }
            return Ok(());
        }
        if meta.input.peek(Token![=]) {
            let _ = meta.value()?.parse::<Expr>()?;
        }
        Ok(())
    });
    if let Err(err) = parsed {
        return Err(Error::other(err.to_string()));
    }
    match path.as_deref() {
        Some("") => {}
        Some(p)
            if p.starts_with('/')
                && p.len() >= 2
                && !p.contains(':')
                && !p.bytes().any(|b| b < 0x20 || b == 0x7f) => {}
        Some(p) => {
            return Err(Error::other(format!(
                "invalid #[{kind}] path {p:?}: must be empty (for the node's own binary) or an absolute path without ':' or control characters"
            )));
        }
        None => {
            return Err(Error::other(format!(
                "#[{kind}] must specify path = \"/<binary>\" (or path = \"\" for the node's own binary)"
            )));
        }
    }
    match function.as_deref() {
        Some(f) if !f.is_empty() && !f.bytes().any(|b| b < 0x20 || b == 0x7f) => Ok(()),
        Some(f) => Err(Error::other(format!(
            "invalid #[{kind}] function {f:?}: must be non-empty without control characters"
        ))),
        None => Err(Error::other(format!(
            "#[{kind}] must specify function = \"<symbol>\""
        ))),
    }
}

fn valid_uprobe_section_rest(rest: &str) -> bool {
    let Some((path, target)) = rest.split_once(':') else {
        return false;
    };
    let valid_path = path.is_empty()
        || (!path.trim_start_matches('/').is_empty()
            && !path.starts_with('.')
            && !path.bytes().any(|b| b < 0x20 || b == 0x7f));
    valid_path
        && !target.is_empty()
        && !target.bytes().any(|b| b < 0x20 || b == 0x7f)
}

// The guest skips unknown sections. Inspect the actual linked programs so
// aliases and macros that emit several hooks get the same checks.
fn check_hooks<'a>(sections: impl Iterator<Item = io::Result<&'a str>>) -> io::Result<()> {
    let mut found = false;
    for section in sections {
        let section = section?;
        if section == ".text" || section.starts_with(".text.") {
            continue;
        }
        match section.split_once('/') {
            Some(("fentry" | "fexit" | "raw_tp" | "raw_tracepoint", target))
                if !target.is_empty() && !target.contains('/') =>
            {
                found = true
            }
            Some(("uprobe" | "uretprobe", rest)) if valid_uprobe_section_rest(rest) => {
                found = true
            }
            _ => {
                return Err(Error::other(format!(
                    "unsupported inline eBPF program section {section:?}: specify a target for each fentry, fexit, raw tracepoint, uprobe or uretprobe hook and omit sleepable"
                )));
            }
        }
    }
    if !found {
        return Err(Error::other(
            "inline eBPF module contains no supported hooks",
        ));
    }
    Ok(())
}

pub(super) fn prepare(module: &syn::ItemMod, opts: &EbpfArgs) -> io::Result<PreparedEbpf> {
    if module.content.is_none() {
        return Err(Error::other("expected an inline eBPF module"));
    }
    check_inputs(module.to_token_stream())?;
    let mode = resolve_compile_mode(opts.mode)?;
    if mode == CompileMode::Source {
        check_source_hooks(module)?;
    }

    let source = prettyplease::unparse(&syn::File {
        shebang: None,
        attrs: Vec::new(),
        items: vec![Item::Mod(module.clone())],
    });

    match mode {
        CompileMode::Source => Ok(PreparedEbpf::RustSource(source)),
        CompileMode::Eager => Ok(PreparedEbpf::Object(compile_eager(
            &module.ident,
            &source,
        )?)),
    }
}

fn compile_eager(ident: &syn::Ident, source: &str) -> io::Result<Vec<u8>> {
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

    // Prepend the nightly sysroot's lib directory so bpf-linker locates libLLVM.
    let sysroot_lib = Command::new("rustup")
        .args(["run", toolchain, "rustc", "--print", "sysroot"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| Path::new(String::from_utf8_lossy(&o.stdout).trim()).join("lib"));

    let target_arch = option_env!("FALSIM_BPF_TARGET_ARCH")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(env::consts::ARCH);

    let mut cmd = Command::new("rustup");
    cmd.args([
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
        "--bin",
        BIN,
        "--target-dir",
    ])
    .arg(&target)
    .current_dir(SDK)
    .env("FALSIM_INLINE_MODULE", input)
    .env("AYA_BPF_TARGET_ARCH", target_arch)
    .env_remove("RUSTC")
    .env_remove("RUSTC_WORKSPACE_WRAPPER")
    .env_remove("RUSTC_WRAPPER")
    .env_remove("CARGO_BUILD_BUILD_DIR")
    .env_remove("CARGO_ENCODED_RUSTFLAGS")
    .env_remove("RUSTFLAGS");

    if let Some(lib_dir) = sysroot_lib {
        let key = if cfg!(target_os = "macos") {
            "DYLD_LIBRARY_PATH"
        } else {
            "LD_LIBRARY_PATH"
        };
        let mut paths = vec![lib_dir];
        if let Some(existing) = env::var_os(key) {
            paths.extend(env::split_paths(&existing));
        }
        if let Ok(joined) = env::join_paths(paths) {
            cmd.env(key, joined);
        }
    }

    let cfg_path = Path::new(SDK).join(".cargo/config.toml");
    if let Some(vdir) = option_env!("FALSIM_BPF_VENDOR_DIR").filter(|s| !s.is_empty()) {
        let abs_vdir = std::path::absolute(Path::new(vdir))?;
        if !abs_vdir.is_dir() {
            return Err(Error::other(format!(
                "FALSIM_BPF_VENDOR_DIR {} does not exist or is not a directory",
                abs_vdir.display()
            )));
        }
        let cfg_dir = Path::new(SDK).join(".cargo");
        fs::create_dir_all(&cfg_dir)?;
        let escaped = abs_vdir
            .to_string_lossy()
            .replace('\\', "\\\\")
            .replace('"', "\\\"");
        fs::write(
            &cfg_path,
            format!(
                "[source.crates-io]\nreplace-with = \"vendored-sources\"\n\n\
                 [source.vendored-sources]\ndirectory = \"{escaped}\"\n"
            ),
        )?;
        cmd.arg("--offline");
    } else if let Err(e) = fs::remove_file(&cfg_path)
        && e.kind() != io::ErrorKind::NotFound
    {
        return Err(e);
    }

    let result = cmd
        .output()
        .map_err(|e| Error::other(format!("starting rustup for the eBPF build: {e}")))?;
    if !result.status.success() {
        return Err(Error::other(format!(
            "building eBPF module {ident} requires {toolchain} with rust-src and bpf-linker on PATH\n{}",
            String::from_utf8_lossy(&result.stderr)
        )));
    }
    let bytes = fs::read(target.join(TARGET).join("release").join(BIN))?;
    let elf = ElfFile64::<object::LittleEndian>::parse(bytes.as_slice()).map_err(Error::other)?;
    check_hooks(
        elf.sections()
            .filter(|section| section.kind() == SectionKind::Text && section.size() > 0)
            .map(|section| section.name().map_err(Error::other)),
    )?;
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use quote::quote;

    #[test]
    fn every_hook_needs_a_supported_target() {
        let valid = [
            ".text",
            ".text.helper",
            "fentry/a",
            "fexit/b",
            "raw_tp/c",
            "raw_tracepoint/d",
        ];
        check_hooks(valid.into_iter().map(Ok)).unwrap();
        assert!(check_hooks([Ok(".text")].into_iter()).is_err());
        for bad in ["fentry", "fexit/", "fentry.s/a", "kprobe/a", "raw_tp"] {
            assert!(check_hooks([Ok("fentry/a"), Ok(bad)].into_iter()).is_err());
        }
    }

    #[test]
    fn external_inputs_cannot_leave_stale_hook_bytes() {
        for input in [
            quote!(option_env!("STRICT_IO")),
            quote!(strict!(option_env)),
            quote!(forward!(first; (core::option_env))),
            quote!(read! { [include_bytes] }),
            quote!(
                use core::option_env as flag;
            ),
            quote!(concat!(core::env!("MODE"), "x")),
            quote!(include_bytes!("data")),
            quote!(include_str!("name")),
            quote!(include!("body.rs")),
            quote!(
                #[path = "/etc/passwd"]
                mod leak;
            ),
        ] {
            assert!(check_inputs(input).is_err());
        }
        check_inputs(quote!(probe(c"env!"))).unwrap();
        check_inputs(quote!(let value = env as u32;)).unwrap();
        check_inputs(quote!(let enabled = !(env == 0);)).unwrap();
        check_inputs(quote!(if !(env == 0) {
            return env != 1;
        }))
        .unwrap();
    }

    #[test]
    fn source_hook_validation_accepts_supported_and_rejects_unsupported() {
        let ok_mod: syn::ItemMod = syn::parse2(quote! {
            mod guard {
                #[fentry(function = "ksys_sync")]
                pub fn on_sync() -> u32 { 0 }
                #[fexit(function = "vfs_write")]
                pub fn on_write() -> u32 { 0 }
                #[raw_tracepoint(tracepoint = "sched_switch")]
                pub fn on_switch() -> u32 { 0 }
            }
        })
        .unwrap();
        check_source_hooks(&ok_mod).unwrap();

        let aliased_mod: syn::ItemMod = syn::parse2(quote! {
            mod aliased {
                use aya_ebpf::macros::{fentry as enter, raw_tracepoint as tracepoint};
                use self::tracepoint as chained_tp;
                #[enter(function = "ksys_sync")]
                pub fn on_sync() -> u32 { 0 }
                #[tracepoint(tracepoint = "sys_enter")]
                pub fn on_enter() -> u32 { 0 }
                #[chained_tp(tracepoint = "sys_exit")]
                pub fn on_exit() -> u32 { 0 }
            }
        })
        .unwrap();
        check_source_hooks(&aliased_mod).unwrap();

        let cyclic_mod: syn::ItemMod = syn::parse2(quote! {
            mod cyclic {
                use self::a as b;
                use self::b as a;
                #[a(function = "ksys_sync")]
                pub fn on_sync() -> u32 { 0 }
            }
        })
        .unwrap();
        check_source_hooks(&cyclic_mod).unwrap();

        for bad in [
            quote!(mod empty { #[inline(never)] fn helper() {} }),
            quote!(mod bad { #[kprobe(function = "ksys_sync")] fn a() -> u32 { 0 } }),
            quote!(mod bad { use aya_ebpf::macros::kprobe as enter; #[enter(function = "ksys_sync")] fn a() -> u32 { 0 } }),
            quote!(mod bad { use aya_ebpf::macros::kprobe as enter; use self::enter as chained; #[chained(function = "ksys_sync")] fn a() -> u32 { 0 } }),
            quote!(mod bad { #[fentry(function = "ksys_sync", sleepable)] fn a() -> u32 { 0 } }),
            quote!(mod bad { #[fentry(function = "bad/name")] fn a() -> u32 { 0 } }),
            quote!(mod bad { #[fentry] fn a() -> u32 { 0 } }),
        ] {
            let m: syn::ItemMod = syn::parse2(bad).unwrap();
            assert!(check_source_hooks(&m).is_err());
        }
    }

    #[test]
    fn parses_ebpf_attribute_args() {
        let a: EbpfArgs = syn::parse2(quote!(track_procs = ["cladefsd", "worker"], eager)).unwrap();
        assert_eq!(a.track_procs, vec!["cladefsd", "worker"]);
        assert_eq!(a.mode, Some(CompileMode::Eager));

        let b: EbpfArgs = syn::parse2(quote!(track_proc = "app", source)).unwrap();
        assert_eq!(b.track_procs, vec!["app"]);
        assert_eq!(b.mode, Some(CompileMode::Source));

        assert!(syn::parse2::<EbpfArgs>(quote!(track_proc = "this_name_is_too_long_16")).is_err());
        assert!(syn::parse2::<EbpfArgs>(quote!(unknown_arg)).is_err());
    }
}
