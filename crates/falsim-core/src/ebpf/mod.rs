//! Host-side pure-Rust declarative eBPF compiler (zero `clang`, zero LLVM).
//!
//! Compiles [`EbpfSpec`] entries attached to a cluster or node into
//! deterministic Linux BPF ELF64 relocatable objects (`.bpf.o`) that
//! `falsim-init` loads and attaches before spawning the guest workload.

pub mod codegen;
pub mod elf;
pub mod rust_compile;

use std::path::Path;

use anyhow::{Context, Result, bail};
use falsim_trace::ebpf::{CompiledEbpfObject, EbpfProgram, EbpfSpec};

const MAX_COMM_LEN: usize = 15;

fn validate_track_procs(track_procs: &[String]) -> Result<()> {
    for p in track_procs {
        if p.is_empty() || p.len() > MAX_COMM_LEN || p.contains('\0') {
            bail!(
                "track_procs entry {p:?} must be 1..={MAX_COMM_LEN} bytes with no NUL characters"
            );
        }
    }
    Ok(())
}

/// Compiles a declarative [`EbpfProgram`] IR directly into deterministic Linux
/// BPF ELF64 bytes (`.bpf.o`).
pub fn compile_program(program: &EbpfProgram) -> Result<Vec<u8>> {
    let compiled = codegen::compile_program(program)?;
    Ok(elf::emit_elf64(&compiled))
}

/// Validates that raw bytes are a structurally valid little-endian 64-bit
/// relocatable BPF ELF64 object (`.bpf.o`) before staging into the initramfs.
pub fn validate_raw_elf64(bytes: &[u8]) -> Result<()> {
    if bytes.len() < 64 {
        bail!(
            "raw eBPF object is too short ({} bytes, need at least 64-byte ELF64 header)",
            bytes.len()
        );
    }
    if &bytes[0..4] != b"\x7fELF" {
        bail!("raw eBPF object does not start with ELF magic");
    }
    if bytes[4] != 2 || bytes[5] != 1 {
        bail!(
            "raw eBPF object must be 64-bit little-endian ELF (got class={} data={})",
            bytes[4],
            bytes[5]
        );
    }
    let e_type = u16::from_le_bytes([bytes[16], bytes[17]]);
    let e_machine = u16::from_le_bytes([bytes[18], bytes[19]]);
    if e_type != 1 || e_machine != 247 {
        bail!(
            "raw eBPF object must be ET_REL EM_BPF (got e_type={e_type} e_machine={e_machine})"
        );
    }
    let e_shoff = u64::from_le_bytes(bytes[40..48].try_into().expect("8-byte slice")) as usize;
    let e_shentsize = u16::from_le_bytes([bytes[58], bytes[59]]) as usize;
    let e_shnum = u16::from_le_bytes([bytes[60], bytes[61]]) as usize;
    let e_shstrndx = u16::from_le_bytes([bytes[62], bytes[63]]) as usize;
    if e_shentsize < 64 || e_shnum == 0 || e_shstrndx >= e_shnum {
        bail!("raw eBPF object has invalid ELF64 section header table metadata");
    }
    let end = e_shnum
        .checked_mul(e_shentsize)
        .and_then(|n| e_shoff.checked_add(n))
        .ok_or_else(|| anyhow::anyhow!("raw eBPF object section header table overflow"))?;
    if end > bytes.len() {
        bail!("raw eBPF object section header table exceeds file length");
    }
    Ok(())
}

/// Compiles one [`EbpfSpec`] into a [`CompiledEbpfObject`] staged at
/// `/falsim/ebpf/<index>.bpf.o`.
pub fn compile_spec(
    spec: &EbpfSpec,
    index: usize,
    cache_dir: &Path,
) -> Result<CompiledEbpfObject> {
    let path = format!("{}/{index}.bpf.o", falsim_init::EBPF_DIR);
    match spec {
        EbpfSpec::Program(prog) => {
            let name = prog
                .name
                .clone()
                .unwrap_or_else(|| format!("ebpf-{index}"));
            let elf = compile_program(prog)
                .with_context(|| format!("compiling declarative eBPF program {name:?}"))?;
            Ok(CompiledEbpfObject {
                name,
                path,
                elf,
                track_procs: Vec::new(),
            })
        }
        EbpfSpec::Object {
            name,
            track_procs,
            bytes,
        } => {
            let label = name.clone().unwrap_or_else(|| format!("ebpf-{index}"));
            validate_track_procs(track_procs)
                .with_context(|| format!("validating track_procs for eBPF object {label:?}"))?;
            validate_raw_elf64(bytes)
                .with_context(|| format!("validating raw eBPF object {label:?}"))?;
            Ok(CompiledEbpfObject {
                name: label,
                path,
                elf: bytes.clone(),
                track_procs: track_procs.clone(),
            })
        }
        EbpfSpec::RustSource {
            name,
            track_procs,
            source,
        } => {
            let label = name.clone().unwrap_or_else(|| format!("ebpf-{index}"));
            validate_track_procs(track_procs)
                .with_context(|| format!("validating track_procs for Rust eBPF {label:?}"))?;
            let elf = rust_compile::compile_rust_source(source, cache_dir)
                .with_context(|| format!("compiling RustSource eBPF module {label:?}"))?;
            Ok(CompiledEbpfObject {
                name: label,
                path,
                elf,
                track_procs: track_procs.clone(),
            })
        }
    }
}

/// Compiles a slice of [`EbpfSpec`] entries for one cluster node.
pub fn compile_specs(specs: &[EbpfSpec], cache_dir: &Path) -> Result<Vec<CompiledEbpfObject>> {
    specs
        .iter()
        .enumerate()
        .map(|(i, s)| compile_spec(s, i, cache_dir))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use falsim_trace::ebpf::{EbpfAttach, EbpfCmpOp, EbpfCond, EbpfExpr, EbpfHook, EbpfStmt};

    #[test]
    fn program_compiles_to_deterministic_elf64() {
        let prog = EbpfProgram {
            name: Some("cladefs-detectors".into()),
            track_procs: vec!["cladefsd".into()],
            hooks: vec![
                EbpfHook {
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
                            name: "ebpf_cladefsd_ext4_buffered_write".into(),
                        },
                        EbpfStmt::ProbeMax {
                            name: "ebpf_cladefsd_ext4_buffered_write_bytes".into(),
                            value: EbpfExpr::Retval,
                        },
                        EbpfStmt::When {
                            cond: EbpfCond::Cmp {
                                op: EbpfCmpOp::Ge,
                                lhs: EbpfExpr::Retval,
                                rhs: EbpfExpr::Int { value: 512 },
                            },
                            then_ops: vec![EbpfStmt::Fail {
                                id: "ebpf_cladefsd_ext4_buffered_write".into(),
                                msg: "buffered write >= 512B (%lld)".into(),
                                args: vec![EbpfExpr::Retval],
                            }],
                            else_ops: Vec::new(),
                        },
                    ],
                },
                EbpfHook {
                    attach: EbpfAttach::Fentry {
                        func: "kvm_mmu_invalidate_start".into(),
                    },
                    filter: None,
                    ops: vec![
                        EbpfStmt::Inc {
                            counter: "mmu_inval".into(),
                            delta: 1,
                        },
                        EbpfStmt::StateSet {
                            slot: 24,
                            value: EbpfExpr::Counter {
                                name: "mmu_inval".into(),
                            },
                        },
                    ],
                },
                EbpfHook {
                    attach: EbpfAttach::Fexit {
                        func: "kvm_mmu_invalidate_end".into(),
                    },
                    filter: None,
                    ops: vec![
                        EbpfStmt::DecSaturating {
                            counter: "mmu_inval".into(),
                        },
                        EbpfStmt::When {
                            cond: EbpfCond::Cmp {
                                op: EbpfCmpOp::Eq,
                                lhs: EbpfExpr::Counter {
                                    name: "mmu_inval".into(),
                                },
                                rhs: EbpfExpr::Int { value: 0 },
                            },
                            then_ops: vec![EbpfStmt::StateClear { slot: 24 }],
                            else_ops: Vec::new(),
                        },
                    ],
                },
                EbpfHook {
                    attach: EbpfAttach::Fentry {
                        func: "kvm_tdp_mmu_map".into(),
                    },
                    filter: None,
                    ops: vec![
                        EbpfStmt::Probe {
                            name: "ebpf_kvm_tdp_mmu_map".into(),
                        },
                        EbpfStmt::When {
                            cond: EbpfCond::Cmp {
                                op: EbpfCmpOp::Gt,
                                lhs: EbpfExpr::Counter {
                                    name: "mmu_inval".into(),
                                },
                                rhs: EbpfExpr::Int { value: 0 },
                            },
                            then_ops: vec![EbpfStmt::Probe {
                                name: "ebpf_kvm_tdp_map_during_mmu_inval".into(),
                            }],
                            else_ops: Vec::new(),
                        },
                    ],
                },
            ],
        };

        let elf1 = compile_program(&prog).expect("compile 1");
        let elf2 = compile_program(&prog).expect("compile 2");
        assert_eq!(elf1, elf2, "ELF64 compilation must be bit-for-bit deterministic");
        validate_raw_elf64(&elf1).expect("valid ELF64");

        // Verify expected sections appear in shstrtab.
        let haystack = String::from_utf8_lossy(&elf1);
        for sec in [
            ".rodata",
            ".data",
            "raw_tp/sched_process_exec",
            "fexit/ext4_buffered_write_iter",
            "fentry/kvm_mmu_invalidate_start",
            "fexit/kvm_mmu_invalidate_end",
            "fentry/kvm_tdp_mmu_map",
            "bpf_falsim_probe",
            "bpf_falsim_probe_max",
            "bpf_falsim_fail_buf",
            "bpf_falsim_state_set",
            "bpf_falsim_state_clear",
            "__falsim_fexit_retval",
        ] {
            assert!(haystack.contains(sec), "compiled ELF missing {sec:?}");
        }
    }

    #[test]
    fn rejects_retval_outside_fexit_and_invalid_state_slots() {
        let bad_retval = EbpfProgram {
            hooks: vec![EbpfHook {
                attach: EbpfAttach::Fentry {
                    func: "ksys_sync".into(),
                },
                filter: None,
                ops: vec![EbpfStmt::When {
                    cond: EbpfCond::Cmp {
                        op: EbpfCmpOp::Gt,
                        lhs: EbpfExpr::Retval,
                        rhs: EbpfExpr::Int { value: 0 },
                    },
                    then_ops: vec![EbpfStmt::Probe { name: "bad".into() }],
                    else_ops: Vec::new(),
                }],
            }],
            ..Default::default()
        };
        let err = compile_program(&bad_retval).expect_err("retval in fentry must fail");
        assert!(format!("{err:#}").contains("fexit"), "{err:#}");

        let bad_slot = EbpfProgram {
            hooks: vec![EbpfHook {
                attach: EbpfAttach::Fentry {
                    func: "ksys_sync".into(),
                },
                filter: None,
                ops: vec![EbpfStmt::StateSet {
                    slot: 32,
                    value: EbpfExpr::Int { value: 1 },
                }],
            }],
            ..Default::default()
        };
        let err = compile_program(&bad_slot).expect_err("slot 32 must fail");
        assert!(format!("{err:#}").contains("slot"), "{err:#}");
    }

    #[test]
    fn rejects_bad_snprintf_format_and_empty_programs() {
        let bad_fmt = EbpfProgram {
            hooks: vec![EbpfHook {
                attach: EbpfAttach::Fexit {
                    func: "ksys_sync".into(),
                },
                filter: None,
                ops: vec![EbpfStmt::Fail {
                    id: "id".into(),
                    msg: "bad %s format".into(),
                    args: vec![EbpfExpr::Retval],
                }],
            }],
            ..Default::default()
        };
        let err = compile_program(&bad_fmt).expect_err("%s in fail format must fail");
        assert!(format!("{err:#}").contains("format"), "{err:#}");

        let empty = EbpfProgram::default();
        assert!(compile_program(&empty).is_err());
    }

    #[test]
    fn rejects_malformed_raw_elf_object() {
        assert!(validate_raw_elf64(b"not an elf").is_err());
        let mut fake = vec![0u8; 64];
        fake[0..4].copy_from_slice(b"\x7fELF");
        fake[4] = 2;
        fake[5] = 1;
        // Wrong machine (x86_64 = 62 instead of EM_BPF = 247).
        fake[16..18].copy_from_slice(&1u16.to_le_bytes());
        fake[18..20].copy_from_slice(&62u16.to_le_bytes());
        assert!(validate_raw_elf64(&fake).is_err());
    }

    #[test]
    fn uprobes_default_probe_names_and_reject_invalid_targets() {
        let wal_save = "go.etcd.io/etcd/server/v3/wal.(*WAL).Save";
        let prog = EbpfProgram::uprobes("/usr/local/bin/etcd", [wal_save]);
        let elf_from_helper = compile_program(&prog).expect("compile uprobes helper");

        // Omitting `ops` in JSON/YAML or leaving `Probe.name` empty compiles identically.
        let prog_omitted_ops: EbpfProgram = serde_json::from_value(serde_json::json!({
            "hooks": [{
                "attach": {
                    "kind": "uprobe",
                    "path": "/usr/local/bin/etcd",
                    "symbol": wal_save
                }
            }]
        }))
        .expect("deserialize hook with omitted ops");
        let elf_omitted_ops = compile_program(&prog_omitted_ops).expect("compile omitted ops");
        assert_eq!(elf_from_helper, elf_omitted_ops);

        let prog_empty_probe_name = EbpfProgram {
            hooks: vec![EbpfHook {
                attach: EbpfAttach::Uprobe {
                    path: "/usr/local/bin/etcd".into(),
                    symbol: wal_save.into(),
                },
                filter: None,
                ops: vec![EbpfStmt::Probe {
                    name: String::new(),
                }],
            }],
            ..Default::default()
        };
        let elf_empty_probe_name =
            compile_program(&prog_empty_probe_name).expect("compile empty probe name uprobe");
        assert_eq!(elf_from_helper, elf_empty_probe_name);

        // An explicit empty `ops: []` must stay inert (must NOT emit `bpf_falsim_probe`).
        let inert_fentry = EbpfProgram {
            hooks: vec![EbpfHook {
                attach: EbpfAttach::Fentry {
                    func: "ksys_sync".into(),
                },
                filter: None,
                ops: Vec::new(),
            }],
            ..Default::default()
        };
        let inert_elf = compile_program(&inert_fentry).expect("compile inert empty-ops hook");
        assert!(
            !inert_elf
                .windows(b"bpf_falsim_probe".len())
                .any(|w| w == b"bpf_falsim_probe"),
            "explicit empty ops must stay inert and not call bpf_falsim_probe"
        );

        // Go generic symbols containing spaces must compile and preserve exact bytes.
        let go_generic = "os.doInRoot[go.shape.struct {}]";
        let generic_elf = compile_program(&EbpfProgram::uprobes("/usr/bin/gh", [go_generic]))
            .expect("compile Go generic symbol with spaces");
        let generic_sec = format!("uprobe//usr/bin/gh:{go_generic}");
        assert!(
            generic_elf
                .windows(generic_sec.len())
                .any(|w| w == generic_sec.as_bytes()),
            "expected Go generic section {generic_sec:?}"
        );

        // 256-byte default probe name succeeds; 257-byte default fails unless overridden.
        let sym_256 = "f".repeat(256);
        let sym_257 = "f".repeat(257);
        compile_program(&EbpfProgram::uprobes("/bin/app", [sym_256.as_str()]))
            .expect("256-byte default probe name must succeed");
        assert!(
            compile_program(&EbpfProgram::uprobes("/bin/app", [sym_257.as_str()])).is_err(),
            "257-byte default probe name must fail"
        );
        compile_program(&EbpfProgram {
            hooks: vec![EbpfHook {
                attach: EbpfAttach::Uprobe {
                    path: "/bin/app".into(),
                    symbol: sym_257,
                },
                filter: None,
                ops: vec![EbpfStmt::Probe {
                    name: "short_override".into(),
                }],
            }],
            ..Default::default()
        })
        .expect("257-byte symbol with explicit short probe name override must succeed");

        let section = format!("uprobe//usr/local/bin/etcd:{wal_save}");
        assert!(
            elf_from_helper
                .windows(section.len())
                .any(|w| w == section.as_bytes()),
            "expected ELF to contain uprobe section {section:?}"
        );
        assert!(
            elf_from_helper
                .windows(wal_save.len())
                .any(|w| w == wal_save.as_bytes()),
            "expected ELF .rodata to contain default probe name {wal_save:?}"
        );

        // Reject relative paths, colon-containing paths, empty symbols, control chars, and ctx args.
        for bad_attach in [
            EbpfAttach::Uprobe {
                path: "relative/bin".into(),
                symbol: "fn_a".into(),
            },
            EbpfAttach::Uprobe {
                path: "/bad:path".into(),
                symbol: "fn_a".into(),
            },
            EbpfAttach::Uprobe {
                path: "/bin/app".into(),
                symbol: String::new(),
            },
            EbpfAttach::Uprobe {
                path: "/bin/app".into(),
                symbol: "bad\nsym".into(),
            },
        ] {
            let bad = EbpfProgram {
                hooks: vec![EbpfHook {
                    attach: bad_attach,
                    filter: None,
                    ops: Vec::new(),
                }],
                ..Default::default()
            };
            assert!(compile_program(&bad).is_err());
        }

        let bad_arg = EbpfProgram {
            hooks: vec![EbpfHook {
                attach: EbpfAttach::Uprobe {
                    path: "/bin/app".into(),
                    symbol: "fn_a".into(),
                },
                filter: None,
                ops: vec![EbpfStmt::ProbeMax {
                    name: "m".into(),
                    value: EbpfExpr::Arg { index: 0 },
                }],
            }],
            ..Default::default()
        };
        assert!(compile_program(&bad_arg).is_err());

        // Uprobe globs emit __falsim_uprobe_sym for default probe names so each
        // matched symbol records its own resolved name, while explicit custom
        // probe names stay static in .rodata.
        let glob_default = compile_program(&EbpfProgram::uprobes(
            "/usr/local/bin/etcd",
            ["*/wal.(*WAL).Save*"],
        ))
        .expect("compile glob uprobe with default probe name");
        validate_raw_elf64(&glob_default).expect("valid glob ELF64");
        assert!(
            glob_default
                .windows(b"__falsim_uprobe_sym".len())
                .any(|w| w == b"__falsim_uprobe_sym"),
            "glob uprobe with default probe name must emit __falsim_uprobe_sym reloc"
        );
        assert!(
            glob_default
                .windows(b"uprobe//usr/local/bin/etcd:*/wal.(*WAL).Save*".len())
                .any(|w| w == b"uprobe//usr/local/bin/etcd:*/wal.(*WAL).Save*"),
            "glob uprobe section name must be preserved"
        );

        let glob_custom = compile_program(&EbpfProgram {
            hooks: vec![EbpfHook {
                attach: EbpfAttach::Uprobe {
                    path: "/usr/lib/libsqlite3.so.0".into(),
                    symbol: "sqlite3Pager*".into(),
                },
                filter: None,
                ops: vec![EbpfStmt::Probe {
                    name: "pager_group".into(),
                }],
            }],
            ..Default::default()
        })
        .expect("compile glob uprobe with explicit custom probe name");
        assert!(
            !glob_custom
                .windows(b"__falsim_uprobe_sym".len())
                .any(|w| w == b"__falsim_uprobe_sym"),
            "explicit custom probe name on glob must use static .rodata, not __falsim_uprobe_sym"
        );
        assert!(
            glob_custom
                .windows(b"pager_group".len())
                .any(|w| w == b"pager_group"),
            "explicit custom probe name must appear in .rodata"
        );
    }
}
