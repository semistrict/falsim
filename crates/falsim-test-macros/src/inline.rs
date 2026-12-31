//! Compile only the annotated module. Cargo owns the kernel dependency graph
//! and the host harness never needs Rust or access to the original ELF.
use std::fs::{self, File};
use std::io::{self, Error};
use std::path::Path;
use std::process::Command;

use object::{Object, ObjectSection, SectionKind, read::elf::ElfFile64};
use proc_macro2::{TokenStream, TokenTree};
use quote::ToTokens;

const SDK: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../sdk/rust-ebpf");
const TARGET: &str = "bpfel-unknown-none";
const BIN: &str = "falsim-inline";

// The outer Cargo build sees only the returned byte literal. Reject external
// inputs even inside another macro, where a syntax-tree visitor would stop.
fn check_inputs(tokens: TokenStream) -> io::Result<()> {
    check_tokens(tokens, false)
}

fn check_tokens(tokens: TokenStream, macro_argument: bool) -> io::Result<()> {
    let mut importing = false;
    let mut tokens = tokens.into_iter().peekable();
    while let Some(token) = tokens.next() {
        match token {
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

// The guest skips unknown sections. Inspect the actual linked programs so
// aliases and macros that emit several hooks get the same checks.
fn check_hooks<'a>(sections: impl Iterator<Item = io::Result<&'a str>>) -> io::Result<()> {
    let mut found = false;
    for section in sections {
        let section = section?;
        if section == ".text" {
            continue;
        }
        match section.split_once('/') {
            Some(("fentry" | "fexit" | "raw_tp" | "raw_tracepoint", target))
                if !target.is_empty() && !target.contains('/') =>
            {
                found = true
            }
            _ => {
                return Err(Error::other(format!(
                    "unsupported inline eBPF program section {section:?}: specify a target for each fentry, fexit or raw tracepoint hook and omit sleepable"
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

pub(super) fn compile(module: &syn::ItemMod) -> io::Result<Vec<u8>> {
    if module.content.is_none() {
        return Err(Error::other("expected an inline eBPF module"));
    }
    check_inputs(module.to_token_stream())?;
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
}
