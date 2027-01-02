// SPDX-License-Identifier: MIT
//! The Falsim SDK for Rust: assertions and test marks a program writes to
//! /dev/falsim, which `falsim check` judges on every run it tries. Outside
//! Falsim there is no /dev/falsim and every call does nothing, so the
//! calls can stay in production code. sdk/README.md says what each one
//! means.
//!
//! ```
//! # let (total, deposited, pending) = (200, 200, vec![1, 2]);
//! falsim_sdk::always!(total == deposited, "ledger-balances", "total={total} deposited={deposited}");
//! falsim_sdk::sometimes!(pending.len() > 1, "settled-with-overlap");
//! ```
//!
//! An id has no spaces. A message is formatted only when it is written.
//! Each id writes a pass or a hit once, and a failure or a miss once, per
//! process, since every write costs the VM an exit.
//!
//! Probes and BUGGIFY cost no exit, so they can go in hot loops:
//!
//! ```
//! falsim_sdk::probe!("recovery-complete");
//! if falsim_sdk::buggify!("slow-commit") {
//!     std::thread::sleep(std::time::Duration::from_millis(100));
//! }
//! ```
//!
//! A probe counts how often the program got there, which `falsim
//! explore` reads to tell a run that reached new code from one that did
//! not. BUGGIFY is true only where the exploring host turned it on: each
//! site is active in a branch or not, as a function of the branch's seed,
//! and an active site fires on a share of its calls.

pub mod cov;
pub mod objects;
pub mod sim;
pub use cov::{
    STATE_SLOTS, SYM_SITES, SymbolDef, buggify_id, has_static_symbol, probe_id, probe_max_id,
    probe_min_id, state_clear, state_tag, state_tag_str,
};
pub use objects::{Assertion, Buggify, ObsKey, Probe, ResponseSite, Signal, SymbolSlot};
pub use sim::{DEFAULT_CONTROL_ADDR, HttpResponse, SimClient};

use std::collections::BTreeSet;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::sync::{Mutex, OnceLock};

/// The device the lines go to: a node's, or in a VM on a node the one in the
/// node's image, mounted at /falsim.
const DEVICES: [&str; 2] = ["/dev/falsim", "/falsim/mark"];

/// What every line starts with: the SDK's word and the protocol version.
const PREFIX: &str = "falsim-sdk 1";

/// The device keeps a write of up to 4096 bytes as one mark.
const LINE_MAX: usize = 4000;

/// How a test ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TestResult {
    Pass,
    Fail,
    Skip,
}

/// The device, opened once per process; None outside Falsim.
fn device() -> Option<&'static File> {
    static DEVICE_FILE: OnceLock<Option<File>> = OnceLock::new();
    DEVICE_FILE
        .get_or_init(|| open_first(OpenOptions::new().append(true), DEVICES))
        .as_ref()
}

/// Returns whether `/dev/falsim` (or `/falsim/mark`) is open in this process.
pub(crate) fn is_mark_active() -> bool {
    device().is_some()
}

/// The first of `paths` that opens.
fn open_first(options: &OpenOptions, paths: [&str; 2]) -> Option<File> {
    paths.iter().find_map(|path| options.open(path).ok())
}

/// The lines written once already, so they are not written again.
static SENT: Mutex<BTreeSet<String>> = Mutex::new(BTreeSet::new());

/// Writes `words` as one line, in one write.
fn say(words: &str) {
    let Some(mut file) = device() else {
        return;
    };
    let mut line = format!("{PREFIX} {}", words.replace('\n', " "));
    if line.len() > LINE_MAX {
        let mut cut = LINE_MAX;
        while !line.is_char_boundary(cut) {
            cut -= 1;
        }
        line.truncate(cut);
    }
    line.push('\n');
    let _ = file.write_all(line.as_bytes());
}

/// Writes `key`'s line the first time only.
fn say_once(key: String, words: impl FnOnce() -> String) {
    if device().is_none() {
        return;
    }
    let first = SENT
        .lock()
        .map(|mut sent| sent.insert(key))
        .unwrap_or(false);
    if first {
        say(&words());
    }
}

/// `words` followed by `message` when there is one.
fn with(words: String, message: String) -> String {
    if message.is_empty() {
        words
    } else {
        format!("{words} {message}")
    }
}

/// `cond` holds every time the program gets here. Returns `cond`.
pub fn always(cond: bool, id: &str, message: impl FnOnce() -> String) -> bool {
    if cond {
        say_once(format!("always pass {id}"), || format!("always pass {id}"));
    } else {
        say_once(format!("always fail {id}"), || {
            with(format!("always fail {id}"), message())
        });
    }
    cond
}

/// Some run should make `cond` true here. Returns `cond`.
pub fn sometimes(cond: bool, id: &str) -> bool {
    let words = if cond {
        format!("sometimes hit {id}")
    } else {
        format!("sometimes miss {id}")
    };
    say_once(words.clone(), || words);
    cond
}

/// No run should get here.
pub fn unreachable(id: &str, message: impl FnOnce() -> String) {
    say_once(format!("unreachable {id}"), || {
        with(format!("unreachable {id}"), message())
    });
}

/// A schedule point: an exit where `falsim check` can switch to another
/// thread or hold this one up, with nothing written to the run's trace. Put
/// one where a switch matters but the code makes no system call, such as
/// between an atomic load and the store computed from it.
pub fn point() {
    if let Some(mut file) = device() {
        let _ = file.write(&[]);
    }
}

/// A test named `name`, which may have spaces, starts.
pub fn test_begin(name: &str) {
    say(&format!("test-begin {name}"));
}

/// The test named `name` ended as `result` says.
pub fn test_end(name: &str, result: TestResult) {
    let word = match result {
        TestResult::Pass => "pass",
        TestResult::Fail => "fail",
        TestResult::Skip => "skip",
    };
    say(&format!("test-end {word} {name}"));
}

/// Run a test already inside a guest and mark its libtest result. A panic
/// writes a failure as it unwinds and continues to the test harness.
///
/// ```
/// fn main() -> std::process::ExitCode {
///     falsim_sdk::guest_test("balance", || assert_eq!(20 + 22, 42))
/// }
/// ```
pub fn guest_test<T: std::process::Termination>(
    name: &str,
    body: impl FnOnce() -> T,
) -> std::process::ExitCode {
    struct Mark<'a>(&'a str, TestResult);

    impl Drop for Mark<'_> {
        fn drop(&mut self) {
            test_end(self.0, self.1);
        }
    }

    test_begin(name);
    let mut mark = Mark(name, TestResult::Fail);
    let code = body().report();
    if code == std::process::ExitCode::SUCCESS {
        mark.1 = TestResult::Pass;
    }
    code
}

/// Formats `sym` as `#<id>` when registered up-front with the host, else its
/// string name so standalone runs remain readable without a cluster spec.
fn mark_symbol_token(sym: SymbolDef) -> String {
    if cov::has_static_symbol(sym.id) {
        format!("#{}", sym.id)
    } else {
        sym.name.to_owned()
    }
}

/// `cond` holds every time the program gets here, addressed by canonical
/// [`SymbolDef`]. Returns `cond`.
pub fn always_id(cond: bool, sym: SymbolDef, message: impl FnOnce() -> String) -> bool {
    let tok = mark_symbol_token(sym);
    always(cond, &tok, message)
}

/// Some run should make `cond` true here, addressed by canonical [`SymbolDef`].
pub fn sometimes_id(cond: bool, sym: SymbolDef) -> bool {
    let tok = mark_symbol_token(sym);
    sometimes(cond, &tok)
}

/// No run should get here, addressed by canonical [`SymbolDef`].
pub fn unreachable_id(sym: SymbolDef, message: impl FnOnce() -> String) {
    let tok = mark_symbol_token(sym);
    unreachable(&tok, message);
}

/// `always!(cond, id)` / `always!(cond, "id")` (with optional format message).
/// Gathered at compile time and registered in one batch before the first check.
/// Bare identifiers enforce uniqueness across the binary at link time.
#[macro_export]
macro_rules! always {
    ($cond:expr, $id:ident $(,)?) => {{
        #[unsafe(export_name = ::core::concat!("__falsim_sym_", ::core::stringify!($id)))]
        #[used]
        static FALSIM_SYM_UNIQUE: u8 = 0;
        ::core::hint::black_box(&FALSIM_SYM_UNIQUE);
        $crate::always!(@static $cond, ::core::stringify!($id), ::std::string::String::new)
    }};
    ($cond:expr, $id:ident, $($message:tt)+) => {{
        #[unsafe(export_name = ::core::concat!("__falsim_sym_", ::core::stringify!($id)))]
        #[used]
        static FALSIM_SYM_UNIQUE: u8 = 0;
        ::core::hint::black_box(&FALSIM_SYM_UNIQUE);
        $crate::always!(@static $cond, ::core::stringify!($id), || ::std::format!($($message)+))
    }};
    ($cond:expr, $id:literal $(,)?) => {{
        $crate::always!(@static $cond, $id, ::std::string::String::new)
    }};
    ($cond:expr, $id:literal, $($message:tt)+) => {{
        $crate::always!(@static $cond, $id, || ::std::format!($($message)+))
    }};
    ($cond:expr, $id:expr $(,)?) => {
        $crate::always($cond, $id, ::std::string::String::new)
    };
    ($cond:expr, $id:expr, $($message:tt)+) => {
        $crate::always($cond, $id, || ::std::format!($($message)+))
    };
    (@static $cond:expr, $name:expr, $msg:expr) => {{
        const FALSIM_NAME: &str = $name;
        static SYM: $crate::objects::StaticSymbolSlot = $crate::objects::StaticSymbolSlot::new(
            FALSIM_NAME,
            $crate::objects::SymbolKind::Assertion,
        );
        #[cfg_attr(target_os = "linux", unsafe(link_section = ".init_array"))]
        #[cfg_attr(target_os = "macos", unsafe(link_section = "__DATA,__mod_init_func"))]
        #[used]
        static SYM_INIT: extern "C" fn() = {
            extern "C" fn init() {
                SYM.enqueue();
            }
            init
        };
        ::core::hint::black_box(&SYM_INIT);
        let cond = $cond;
        if let ::core::option::Option::Some(id) = SYM.id_or_register() {
            $crate::always_id(cond, $crate::SymbolDef::new(id, FALSIM_NAME), $msg)
        } else {
            $crate::always(cond, FALSIM_NAME, $msg)
        }
    }};
}

/// `always_id!(cond, sym)` or `always_id!(cond, sym, "format", args...)`.
#[macro_export]
macro_rules! always_id {
    ($cond:expr, $sym:expr $(,)?) => {
        $crate::always_id($cond, $sym, ::std::string::String::new)
    };
    ($cond:expr, $sym:expr, $($message:tt)+) => {
        $crate::always_id($cond, $sym, || ::std::format!($($message)+))
    };
}

/// `sometimes!(cond, id)` / `sometimes!(cond, "id")`.
/// Gathered at compile time and registered in one batch before the first check.
/// Bare identifiers enforce uniqueness across the binary at link time.
#[macro_export]
macro_rules! sometimes {
    ($cond:expr, $id:ident $(,)?) => {{
        #[unsafe(export_name = ::core::concat!("__falsim_sym_", ::core::stringify!($id)))]
        #[used]
        static FALSIM_SYM_UNIQUE: u8 = 0;
        ::core::hint::black_box(&FALSIM_SYM_UNIQUE);
        $crate::sometimes!(@static $cond, ::core::stringify!($id))
    }};
    ($cond:expr, $id:literal $(,)?) => {{
        $crate::sometimes!(@static $cond, $id)
    }};
    ($cond:expr, $id:expr $(,)?) => {
        $crate::sometimes($cond, $id)
    };
    (@static $cond:expr, $name:expr) => {{
        const FALSIM_NAME: &str = $name;
        static SYM: $crate::objects::StaticSymbolSlot = $crate::objects::StaticSymbolSlot::new(
            FALSIM_NAME,
            $crate::objects::SymbolKind::Assertion,
        );
        #[cfg_attr(target_os = "linux", unsafe(link_section = ".init_array"))]
        #[cfg_attr(target_os = "macos", unsafe(link_section = "__DATA,__mod_init_func"))]
        #[used]
        static SYM_INIT: extern "C" fn() = {
            extern "C" fn init() {
                SYM.enqueue();
            }
            init
        };
        ::core::hint::black_box(&SYM_INIT);
        let cond = $cond;
        if let ::core::option::Option::Some(id) = SYM.id_or_register() {
            $crate::sometimes_id(cond, $crate::SymbolDef::new(id, FALSIM_NAME))
        } else {
            $crate::sometimes(cond, FALSIM_NAME)
        }
    }};
}

/// `sometimes_id!(cond, sym)`.
#[macro_export]
macro_rules! sometimes_id {
    ($cond:expr, $sym:expr $(,)?) => {
        $crate::sometimes_id($cond, $sym)
    };
}

/// `unreachable!(id)` / `unreachable!("id")` (with optional format message),
/// called by its path `falsim_sdk::unreachable!` beside the standard macro.
/// Bare identifiers enforce uniqueness across the binary at link time.
#[macro_export]
macro_rules! unreachable {
    ($id:ident $(,)?) => {{
        #[unsafe(export_name = ::core::concat!("__falsim_sym_", ::core::stringify!($id)))]
        #[used]
        static FALSIM_SYM_UNIQUE: u8 = 0;
        ::core::hint::black_box(&FALSIM_SYM_UNIQUE);
        $crate::unreachable!(@static ::core::stringify!($id), ::std::string::String::new)
    }};
    ($id:ident, $($message:tt)+) => {{
        #[unsafe(export_name = ::core::concat!("__falsim_sym_", ::core::stringify!($id)))]
        #[used]
        static FALSIM_SYM_UNIQUE: u8 = 0;
        ::core::hint::black_box(&FALSIM_SYM_UNIQUE);
        $crate::unreachable!(@static ::core::stringify!($id), || ::std::format!($($message)+))
    }};
    ($id:literal $(,)?) => {{
        $crate::unreachable!(@static $id, ::std::string::String::new)
    }};
    ($id:literal, $($message:tt)+) => {{
        $crate::unreachable!(@static $id, || ::std::format!($($message)+))
    }};
    ($id:expr $(,)?) => {
        $crate::unreachable($id, ::std::string::String::new)
    };
    ($id:expr, $($message:tt)+) => {
        $crate::unreachable($id, || ::std::format!($($message)+))
    };
    (@static $name:expr, $msg:expr) => {{
        const FALSIM_NAME: &str = $name;
        static SYM: $crate::objects::StaticSymbolSlot = $crate::objects::StaticSymbolSlot::new(
            FALSIM_NAME,
            $crate::objects::SymbolKind::Assertion,
        );
        #[cfg_attr(target_os = "linux", unsafe(link_section = ".init_array"))]
        #[cfg_attr(target_os = "macos", unsafe(link_section = "__DATA,__mod_init_func"))]
        #[used]
        static SYM_INIT: extern "C" fn() = {
            extern "C" fn init() {
                SYM.enqueue();
            }
            init
        };
        ::core::hint::black_box(&SYM_INIT);
        if let ::core::option::Option::Some(id) = SYM.id_or_register() {
            $crate::unreachable_id($crate::SymbolDef::new(id, FALSIM_NAME), $msg)
        } else {
            $crate::unreachable(FALSIM_NAME, $msg)
        }
    }};
}

/// `unreachable_id!(sym)` or `unreachable_id!(sym, "format", args...)`.
#[macro_export]
macro_rules! unreachable_id {
    ($sym:expr $(,)?) => {
        $crate::unreachable_id($sym, ::std::string::String::new)
    };
    ($sym:expr, $($message:tt)+) => {
        $crate::unreachable_id($sym, || ::std::format!($($message)+))
    };
}

/// Declares an up-front canonical symbol table with dense compile-time
/// [`SymbolDef`] IDs (`0, 1, 2, ...`) and an `ALL: &[&str]` slice to pass to
/// `Suite::symbols` / `ClusterSpecFile::symbols`.
#[macro_export]
macro_rules! define_symbols {
    (
        $vis:vis mod $mod_name:ident {
            $( $const_vis:vis const $name:ident = $lit:literal; )*
        }
    ) => {
        $vis mod $mod_name {
            #[allow(unused_imports)]
            use $crate::SymbolDef;

            $crate::define_symbols!(@items 0u32; $( $const_vis const $name = $lit; )*);

            pub const ALL: &[&str] = &[ $( $lit ),* ];
            pub const COUNT: usize = ALL.len();
        }
    };
    (
        $vis:vis mod $mod_name:ident {
            $( $name:ident = $lit:literal ),* $(,)?
        }
    ) => {
        $crate::define_symbols! {
            $vis mod $mod_name {
                $( pub const $name = $lit; )*
            }
        }
    };
    (@items $idx:expr;) => {};
    (@items $idx:expr; $const_vis:vis const $name:ident = $lit:literal; $( $rest:tt )*) => {
        $const_vis const $name: $crate::SymbolDef = $crate::SymbolDef::new($idx, $lit);
        $crate::define_symbols!(@items ($idx + 1u32); $( $rest )*);
    };
}
