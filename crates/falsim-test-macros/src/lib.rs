//! Attribute implementation for falsim-test.
use proc_macro::TokenStream;
use quote::quote;
use syn::{Expr, ItemFn, parse_macro_input};

/// Run the annotated test in a Falsim guest. The optional expression configures
/// the host suite and is evaluated only when libtest selects this test.
#[proc_macro_attribute]
pub fn test(args: TokenStream, input: TokenStream) -> TokenStream {
    let suite = if args.is_empty() {
        quote!(::falsim_test::Suite::default())
    } else {
        let expr = parse_macro_input!(args as Expr);
        quote!(#expr)
    };
    let mut function = parse_macro_input!(input as ItemFn);
    let sig = &function.sig;
    if !sig.inputs.is_empty()
        || !sig.generics.params.is_empty()
        || sig.unsafety.is_some()
        || sig.abi.is_some()
        || sig.constness.is_some()
    {
        return syn::Error::new_spanned(sig, "expected a safe Rust function with no parameters")
            .into_compile_error()
            .into();
    }
    for attr in &function.attrs {
        if attr.path().is_ident("should_panic") || attr.path().is_ident("test") {
            return syn::Error::new_spanned(
                attr,
                "use #[falsim_test::test] alone and check expected panics inside the guest",
            )
            .into_compile_error()
            .into();
        }
    }
    let name = &sig.ident;
    let body = if sig.asyncness.is_some() {
        quote!(|| ::falsim_test::__block_on(#name()))
    } else {
        quote!(#name)
    };
    let attrs = std::mem::take(&mut function.attrs);
    let vis = std::mem::replace(&mut function.vis, syn::Visibility::Inherited);
    quote! {
        #(#attrs)*
        #[::core::prelude::v1::test]
        #vis fn #name() -> ::std::process::ExitCode {
            #function
            ::falsim_test::__run(
                concat!(module_path!(), "::", stringify!(#name)),
                file!(),
                || #suite,
                #body,
            )
        }
    }
    .into()
}

mod inline;

/// Define a self-contained inline Aya eBPF module for the guest kernel. The
/// host sees a function of the same name returning an `EbpfSpec` for
/// `Suite::node_ebpf`.
///
/// By default (hermetic mode, suitable for Bazel, Nix, offline CI, and macOS),
/// this macro validates the module and emits `EbpfSpec::RustSource` so Falsim
/// (or Hotbed L0) compiles and caches the BPF object on demand. Pass `eager`
/// (`#[falsim_test::ebpf(eager)]`) or set `FALSIM_EBPF_COMPILE=eager` to compile
/// during macro expansion and emit `EbpfSpec::Object`.
///
/// Optional tracked process basenames can be configured with
/// `#[falsim_test::ebpf(track_procs = ["cladefsd"])]`.
#[proc_macro_attribute]
pub fn ebpf(args: TokenStream, input: TokenStream) -> TokenStream {
    let opts = parse_macro_input!(args as inline::EbpfArgs);
    let module = parse_macro_input!(input as syn::ItemMod);
    let vis = &module.vis;
    let name = &module.ident;
    let track_procs = &opts.track_procs;

    match inline::prepare(&module, &opts) {
        Ok(inline::PreparedEbpf::RustSource(source)) => quote! {
            #vis fn #name() -> ::falsim_test::ebpf::EbpfSpec {
                ::falsim_test::ebpf::EbpfSpec::RustSource {
                    name: Some(stringify!(#name).into()),
                    track_procs: vec![#(#track_procs.into()),*],
                    source: #source.into(),
                }
            }
        }
        .into(),
        Ok(inline::PreparedEbpf::Object(bytes)) => {
            let lit = syn::LitByteStr::new(&bytes, name.span());
            quote! {
                #vis fn #name() -> ::falsim_test::ebpf::EbpfSpec {
                    ::falsim_test::ebpf::EbpfSpec::Object {
                        name: Some(stringify!(#name).into()),
                        track_procs: vec![#(#track_procs.into()),*],
                        bytes: #lit.to_vec(),
                    }
                }
            }
            .into()
        }
        Err(e) => syn::Error::new(name.span(), e).into_compile_error().into(),
    }
}
