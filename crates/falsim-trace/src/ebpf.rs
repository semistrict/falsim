//! Declarative eBPF tracing & invariant detection IR and wire types.
//!
//! Users attach [`EbpfSpec`] entries to a [`ClusterSpecFile`](crate::cluster::ClusterSpecFile)
//! or [`NodeSpecFile`](crate::cluster::NodeSpecFile) as one of:
//! - [`EbpfSpec::Program`]: a typed declarative IR compiled in pure Rust on the host,
//! - [`EbpfSpec::RustSource`]: self-contained `aya-ebpf` Rust source compiled on the
//!   Falsim host (or Hotbed L0 server) with content-hash caching, or
//! - [`EbpfSpec::Object`]: raw precompiled ELF64 `.bpf.o` bytes (base64-encoded in JSON/YAML/TOML).
//!
//! Host compilation produces deterministic [`CompiledEbpfObject`] entries persisted on
//! [`Spec`](crate::manifest::Spec) so recorded runs stay self-contained and replay identically.

use serde::{Deserialize, Serialize};

/// Declarative, Rust Aya source, or precompiled eBPF program specification
/// attached to a cluster or node.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum EbpfSpec {
    /// Declarative structured IR compiled directly to Linux BPF ELF64 in pure Rust.
    Program(EbpfProgram),
    /// Raw precompiled BPF ELF64 object (`.bpf.o`) escape hatch.
    Object {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        name: Option<String>,
        /// Optional process basenames (`comm`, <= 15 bytes) automatically tracked
        /// by TGID across `exec`/`fork` for `falsim_ebpf::is_tracked_proc()`.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        track_procs: Vec<String>,
        #[serde(with = "base64_bytes")]
        bytes: Vec<u8>,
    },
    /// Self-contained `no_std` Aya Rust module source compiled by Falsim on the
    /// host or Hotbed L0 server with content-hash caching into a deterministic
    /// ELF64 object persisted on [`Spec`](crate::manifest::Spec).
    RustSource {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        name: Option<String>,
        /// Optional process basenames (`comm`, <= 15 bytes) automatically tracked
        /// by TGID across `exec`/`fork` for `falsim_ebpf::is_tracked_proc()`.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        track_procs: Vec<String>,
        /// Self-contained `no_std` Rust module source using `aya_ebpf` and `falsim_ebpf`.
        source: String,
    },
}

impl EbpfSpec {
    /// Builds a declarative eBPF program attaching a userspace entry `uprobe`
    /// to each symbol in `symbols` inside `path`. Each probe defaults its
    /// name to the full trapped symbol name.
    pub fn uprobes(
        path: impl Into<String>,
        symbols: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        Self::Program(EbpfProgram::uprobes(path, symbols))
    }
}

/// Declarative eBPF tracing & invariant detector program IR.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EbpfProgram {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Process basenames (`comm`, <= 15 bytes) automatically tracked across
    /// `raw_tp/sched_process_exec` so all threads of a tracked process match
    /// `proc == "<name>"` even when worker threads rename their `comm`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub track_procs: Vec<String>,
    /// Kernel hooks compiled into ELF64 sections and attached by `falsim-init`.
    #[serde(default)]
    pub hooks: Vec<EbpfHook>,
}

impl EbpfProgram {
    /// Builds a program attaching a userspace entry `uprobe` to each symbol in
    /// `symbols` inside `path`, defaulting each probe name to the full trapped
    /// symbol name.
    pub fn uprobes(
        path: impl Into<String>,
        symbols: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        let path = path.into();
        let hooks = symbols
            .into_iter()
            .map(|sym| EbpfHook::uprobe(path.clone(), sym))
            .collect();
        Self {
            name: None,
            track_procs: Vec::new(),
            hooks,
        }
    }
}

fn default_hook_ops() -> Vec<EbpfStmt> {
    vec![EbpfStmt::Probe {
        name: String::new(),
    }]
}

/// One kernel or userspace attach point and its declarative handler body.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EbpfHook {
    pub attach: EbpfAttach,
    /// Optional entry predicate evaluated before running `ops`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filter: Option<EbpfCond>,
    /// Statements executed when `filter` is absent or evaluates to true.
    /// When `ops` is omitted during deserialization, defaults to recording a
    /// named probe whose name is the attached function or tracepoint name
    /// (`attach.default_probe_name()`). An explicit empty `ops: []` stays
    /// inert. Symbols longer than 256 UTF-8 bytes require an explicit shorter
    /// probe name override.
    #[serde(default = "default_hook_ops")]
    pub ops: Vec<EbpfStmt>,
}

impl EbpfHook {
    /// Creates a userspace entry `uprobe` hook that records a probe named after
    /// the trapped `symbol`.
    pub fn uprobe(path: impl Into<String>, symbol: impl Into<String>) -> Self {
        let symbol = symbol.into();
        Self {
            attach: EbpfAttach::Uprobe {
                path: path.into(),
                symbol: symbol.clone(),
            },
            filter: None,
            ops: vec![EbpfStmt::Probe { name: symbol }],
        }
    }

    /// Creates a userspace return `uretprobe` hook that records a probe named
    /// after the trapped `symbol`.
    pub fn uretprobe(path: impl Into<String>, symbol: impl Into<String>) -> Self {
        let symbol = symbol.into();
        Self {
            attach: EbpfAttach::Uretprobe {
                path: path.into(),
                symbol: symbol.clone(),
            },
            filter: None,
            ops: vec![EbpfStmt::Probe { name: symbol }],
        }
    }
}

/// Kernel or userspace hook attachment target.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum EbpfAttach {
    /// Function entry trampoline (`fentry/<func>`).
    Fentry { func: String },
    /// Function exit trampoline (`fexit/<func>`), enabling `retval()`.
    Fexit { func: String },
    /// Raw kernel tracepoint (`raw_tp/<name>`).
    RawTp { name: String },
    /// Userspace function entry probe (`uprobe/<path>:<symbol>`).
    /// `symbol` may be an exact ELF `.symtab`/`.dynsym` symbol name, a Go
    /// `.gopclntab` function name, a wildcard glob pattern (`*`, `?`, e.g.
    /// `sqlite3Pager*` or `*/wal.(*WAL).*`), or a `0x`-prefixed file offset.
    /// Glob patterns expand deterministically over all matching executable
    /// symbols (failing closed on zero matches or exceeding the match limit),
    /// recording each matched symbol's own resolved name by default.
    Uprobe { path: String, symbol: String },
    /// Userspace function return probe (`uretprobe/<path>:<symbol>`).
    /// Supports exact symbols, wildcard globs, and `0x` file offsets. Avoid on
    /// Go binaries where goroutine stack growth conflicts with return
    /// trampolines; use [`EbpfAttach::Uprobe`] instead.
    Uretprobe { path: String, symbol: String },
}

impl EbpfAttach {
    /// Returns the default probe name for this attach point: the full trapped
    /// function, symbol, or tracepoint name.
    pub fn default_probe_name(&self) -> &str {
        match self {
            Self::Fentry { func } | Self::Fexit { func } => func,
            Self::RawTp { name } => name,
            Self::Uprobe { symbol, .. } | Self::Uretprobe { symbol, .. } => symbol,
        }
    }
}

/// Returns `true` when `symbol` contains a wildcard (`*` or `?`) for uprobe
/// symbol glob expansion.
///
/// Hex file offsets (`0x...`) are never globs. A `*` in a Go pointer-receiver
/// prefix (`(*Ident`) is treated as a literal `*` rather than a wildcard so
/// exact Go method names such as `go.etcd.io/etcd/server/v3/wal.(*WAL).Save`
/// resolve as exact symbols while `*/wal.(*WAL).*` and `sqlite3Pager*` expand
/// as globs.
pub fn is_uprobe_glob(symbol: &str) -> bool {
    if symbol.starts_with("0x") || symbol.starts_with("0X") {
        return false;
    }
    let chars: Vec<char> = symbol.chars().collect();
    for (i, &c) in chars.iter().enumerate() {
        if c == '?' {
            return true;
        }
        if c == '*' {
            let is_go_ptr = i > 0
                && chars[i - 1] == '('
                && chars
                    .get(i + 1)
                    .is_some_and(|&next| next.is_alphabetic() || next == '_');
            if !is_go_ptr {
                return true;
            }
        }
    }
    false
}

/// Arithmetic or bitwise binary operator over 64-bit values.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EbpfBinOp {
    Add,
    Sub,
    Mul,
    BitAnd,
    BitOr,
    Shl,
    Shr,
}

/// Signed 64-bit comparison operator.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EbpfCmpOp {
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
}

/// Scalar 64-bit expression evaluated inside a BPF hook.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum EbpfExpr {
    /// Signed 64-bit integer constant.
    Int { value: i64 },
    /// Function return value in an `fexit` hook (resolved dynamically from
    /// `/sys/kernel/btf/vmlinux` `BTF_KIND_FUNC_PROTO` by `falsim-init`).
    Retval,
    /// Hook context argument slot `ctx[index]` (`0..=5`).
    Arg { index: u8 },
    /// Named 64-bit `.data` counter/gauge (`@name`).
    Counter { name: String },
    /// Current process TGID (`bpf_get_current_pid_tgid() >> 32`).
    Pid,
    /// Current kernel thread ID (`bpf_get_current_pid_tgid() & 0xffff_ffff`).
    Tid,
    /// Binary arithmetic or bitwise expression.
    Bin {
        op: EbpfBinOp,
        lhs: Box<EbpfExpr>,
        rhs: Box<EbpfExpr>,
    },
}

/// Boolean predicate evaluated inside a BPF hook.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum EbpfCond {
    True,
    False,
    /// Matches tracked process TGID (via `sched_process_exec`) or current `comm`.
    ProcEq { name: String },
    /// Negation of [`EbpfCond::ProcEq`].
    ProcNe { name: String },
    /// Matches current thread `comm` directly (`bpf_get_current_comm`).
    CommEq { name: String },
    /// Negation of [`EbpfCond::CommEq`].
    CommNe { name: String },
    /// Signed 64-bit comparison between two scalar expressions.
    Cmp {
        op: EbpfCmpOp,
        lhs: EbpfExpr,
        rhs: EbpfExpr,
    },
    /// Short-circuit logical conjunction.
    And { conds: Vec<EbpfCond> },
    /// Short-circuit logical disjunction.
    Or { conds: Vec<EbpfCond> },
    /// Logical negation.
    Not { cond: Box<EbpfCond> },
}

fn default_delta_one() -> i64 {
    1
}

/// Statement executed inside a BPF hook body.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum EbpfStmt {
    /// Record a named probe hit (`bpf_falsim_probe`). When `name` is empty or
    /// omitted, defaults to the hook's attached function/symbol name.
    Probe {
        #[serde(default)]
        name: String,
    },
    /// Record a continuous maximum value (`bpf_falsim_probe_max`).
    ProbeMax { name: String, value: EbpfExpr },
    /// Set semantic state slot `0..32` (`bpf_falsim_state_set`).
    StateSet { slot: u32, value: EbpfExpr },
    /// Clear semantic state slot `0..32` (`bpf_falsim_state_clear`).
    StateClear { slot: u32 },
    /// Report a kernel-detected invariant violation (`bpf_falsim_fail` or
    /// `bpf_snprintf` + `bpf_falsim_fail_buf` when `args` is non-empty).
    Fail {
        id: String,
        #[serde(default)]
        msg: String,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        args: Vec<EbpfExpr>,
    },
    /// Trigger a synchronous deterministic schedule point (`bpf_falsim_point`).
    Point,
    /// Atomically add `delta` (default 1) to named `.data` counter `@counter`.
    Inc {
        counter: String,
        #[serde(default = "default_delta_one")]
        delta: i64,
    },
    /// Atomically subtract `delta` (default 1) from named `.data` counter `@counter`.
    Dec {
        counter: String,
        #[serde(default = "default_delta_one")]
        delta: i64,
    },
    /// Decrement `@counter` by 1 if greater than 0 (saturates at 0).
    DecSaturating { counter: String },
    /// Assign `value` to named `.data` counter `@counter`.
    Set { counter: String, value: EbpfExpr },
    /// Conditional branch.
    When {
        cond: EbpfCond,
        then_ops: Vec<EbpfStmt>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        else_ops: Vec<EbpfStmt>,
    },
    /// Early return `0` from the current hook.
    Return,
}

/// Deterministic compiled ELF64 object persisted in [`Spec`](crate::manifest::Spec)
/// so recorded runs and replays carry exact initramfs eBPF payloads without
/// requiring the original source spec or invoking a compiler on replay.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompiledEbpfObject {
    pub name: String,
    pub path: String,
    #[serde(with = "base64_bytes")]
    pub elf: Vec<u8>,
    /// Optional process basenames tracked by TGID inside `falsim-init`.
    pub track_procs: Vec<String>,
}

/// Strict RFC 4648 standard base64 serde helper with zero external dependencies.
pub mod base64_bytes {
    use serde::{Deserializer, Serializer, de};

    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

    pub fn encode(input: &[u8]) -> String {
        let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
        let mut i = 0;
        while i + 3 <= input.len() {
            let n = ((input[i] as u32) << 16) | ((input[i + 1] as u32) << 8) | (input[i + 2] as u32);
            out.push(TABLE[((n >> 18) & 63) as usize] as char);
            out.push(TABLE[((n >> 12) & 63) as usize] as char);
            out.push(TABLE[((n >> 6) & 63) as usize] as char);
            out.push(TABLE[(n & 63) as usize] as char);
            i += 3;
        }
        let rem = input.len() - i;
        if rem == 1 {
            let n = (input[i] as u32) << 16;
            out.push(TABLE[((n >> 18) & 63) as usize] as char);
            out.push(TABLE[((n >> 12) & 63) as usize] as char);
            out.push('=');
            out.push('=');
        } else if rem == 2 {
            let n = ((input[i] as u32) << 16) | ((input[i + 1] as u32) << 8);
            out.push(TABLE[((n >> 18) & 63) as usize] as char);
            out.push(TABLE[((n >> 12) & 63) as usize] as char);
            out.push(TABLE[((n >> 6) & 63) as usize] as char);
            out.push('=');
        }
        out
    }

    fn val(b: u8) -> Option<u8> {
        match b {
            b'A'..=b'Z' => Some(b - b'A'),
            b'a'..=b'z' => Some(b - b'a' + 26),
            b'0'..=b'9' => Some(b - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }

    pub fn decode(s: &str) -> Result<Vec<u8>, String> {
        let raw: Vec<u8> = s
            .bytes()
            .filter(|b| !matches!(b, b' ' | b'\n' | b'\r' | b'\t'))
            .collect();
        if !raw.len().is_multiple_of(4) {
            return Err(format!("invalid base64 length {}", raw.len()));
        }
        let mut out = Vec::with_capacity((raw.len() / 4) * 3);
        let chunks = raw.as_chunks::<4>().0;
        let total_chunks = chunks.len();
        for (idx, c) in chunks.iter().enumerate() {
            let is_last = idx + 1 == total_chunks;
            let a = val(c[0]).ok_or_else(|| format!("invalid base64 byte {:?}", c[0] as char))?;
            let b = val(c[1]).ok_or_else(|| format!("invalid base64 byte {:?}", c[1] as char))?;
            if c[2] == b'=' {
                if !is_last || c[3] != b'=' {
                    return Err("invalid base64 padding".into());
                }
                if (b & 0x0f) != 0 {
                    return Err("non-zero base64 trailing bits".into());
                }
                out.push((a << 2) | (b >> 4));
            } else if c[3] == b'=' {
                if !is_last {
                    return Err("invalid base64 padding".into());
                }
                let d = val(c[2]).ok_or_else(|| format!("invalid base64 byte {:?}", c[2] as char))?;
                if (d & 0x03) != 0 {
                    return Err("non-zero base64 trailing bits".into());
                }
                out.push((a << 2) | (b >> 4));
                out.push((b << 4) | (d >> 2));
            } else {
                let d = val(c[2]).ok_or_else(|| format!("invalid base64 byte {:?}", c[2] as char))?;
                let e = val(c[3]).ok_or_else(|| format!("invalid base64 byte {:?}", c[3] as char))?;
                out.push((a << 2) | (b >> 4));
                out.push((b << 4) | (d >> 2));
                out.push((d << 6) | e);
            }
        }
        Ok(out)
    }

    pub fn serialize<S>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&encode(bytes))
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Vec<u8>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let s = <String as serde::Deserialize>::deserialize(deserializer)?;
        decode(&s).map_err(de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_round_trip_and_rejects_malformed() {
        for input in [
            b"".as_slice(),
            b"a",
            b"ab",
            b"abc",
            b"\x7fELF\x02\x01\x01\x00",
        ] {
            let enc = base64_bytes::encode(input);
            let dec = base64_bytes::decode(&enc).expect("valid base64");
            assert_eq!(dec, input);
        }
        assert!(base64_bytes::decode("abc").is_err());
        assert!(base64_bytes::decode("ab=c").is_err());
        assert!(base64_bytes::decode("!!!=").is_err());
        assert!(base64_bytes::decode("AB==").is_err());
    }

    #[test]
    fn ebpf_spec_json_round_trip() {
        let specs = vec![
            EbpfSpec::Program(EbpfProgram {
                name: Some("det".into()),
                track_procs: vec!["cladefsd".into()],
                hooks: vec![EbpfHook {
                    attach: EbpfAttach::Fexit {
                        func: "ext4_buffered_write_iter".into(),
                    },
                    filter: Some(EbpfCond::And {
                        conds: vec![
                            EbpfCond::ProcEq {
                                name: "cladefsd".into(),
                            },
                            EbpfCond::Cmp {
                                op: EbpfCmpOp::Gt,
                                lhs: EbpfExpr::Retval,
                                rhs: EbpfExpr::Int { value: 0 },
                            },
                        ],
                    }),
                    ops: vec![
                        EbpfStmt::Probe {
                            name: "ebpf_write".into(),
                        },
                        EbpfStmt::ProbeMax {
                            name: "ebpf_write_bytes".into(),
                            value: EbpfExpr::Retval,
                        },
                    ],
                }],
            }),
            EbpfSpec::Object {
                name: Some("raw".into()),
                track_procs: vec!["cladefsd".into()],
                bytes: b"\x7fELF\x02\x01\x01\x00".to_vec(),
            },
            EbpfSpec::RustSource {
                name: Some("aya".into()),
                track_procs: vec!["cladefsd".into()],
                source: "mod guard {}".into(),
            },
        ];
        let json = serde_json::to_string(&specs).expect("serialize");
        let parsed: Vec<EbpfSpec> = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(parsed, specs);

        // Declarative Object JSON without optional track_procs deserializes cleanly.
        let obj: EbpfSpec =
            serde_json::from_str(r#"{"kind":"object","bytes":"f0VMRg=="}"#).expect("object spec");
        assert_eq!(
            obj,
            EbpfSpec::Object {
                name: None,
                track_procs: Vec::new(),
                bytes: b"\x7fELF".to_vec(),
            }
        );

        let compiled = CompiledEbpfObject {
            name: "n".into(),
            path: "/falsim/ebpf/0.bpf.o".into(),
            elf: b"\x7fELF".to_vec(),
            track_procs: Vec::new(),
        };
        let obj_json = serde_json::to_string(&compiled).expect("serialize compiled");
        let round: CompiledEbpfObject = serde_json::from_str(&obj_json).expect("deserialize");
        assert_eq!(round, compiled);
    }

    #[test]
    fn uprobe_glob_detection_respects_go_pointer_receivers_and_hex_offsets() {
        assert!(!is_uprobe_glob("main"));
        assert!(!is_uprobe_glob("0x1234"));
        assert!(!is_uprobe_glob("0Xabcd"));
        assert!(!is_uprobe_glob("go.etcd.io/etcd/server/v3/wal.(*WAL).Save"));
        assert!(!is_uprobe_glob(
            "go.etcd.io/etcd/server/v3/etcdserver.(*EtcdServer).applyEntryNormal"
        ));
        assert!(!is_uprobe_glob("pkg.(*Δ).Read"));

        assert!(is_uprobe_glob("sqlite3Pager*"));
        assert!(is_uprobe_glob("wal.*"));
        assert!(is_uprobe_glob("(*EtcdServer).*"));
        assert!(is_uprobe_glob("*.(*EtcdServer).*"));
        assert!(is_uprobe_glob("*.(*Etcd*).*"));
        assert!(is_uprobe_glob("pkg.(*Δ).*"));
        assert!(is_uprobe_glob("uprobe_stage_?"));
        assert!(is_uprobe_glob("*"));
    }
}
