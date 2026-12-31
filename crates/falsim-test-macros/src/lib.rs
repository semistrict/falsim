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
