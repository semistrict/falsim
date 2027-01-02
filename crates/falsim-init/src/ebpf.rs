//! Zero-dependency ELF64 + `/sys/kernel/btf/vmlinux` BTF + CO-RE + `SYS_bpf`
//! loader built directly into `falsim-init` (PID 1).
//!
//! Loads and attaches `fentry/<fn>`, `fexit/<fn>`, and `raw_tp/<tp>` programs
//! from ELF64 objects staged in the initramfs before the guest workload starts,
//! holding all BPF link, program, and map FDs open for the workload's lifetime.
//!
//! Supports:
//! - `.rodata*` frozen `BPF_F_RDONLY_PROG` array maps (`__str` kfunc params)
//! - `.data*` / `.bss*` writable array maps (shared counters and state)
//! - Legacy/Aya `maps` sections (`bpf_map_def`) and BTF-defined `.maps`
//!   sections (`BPF_MAP_TYPE_HASH`, `ARRAY`, `PERCPU_ARRAY`, `PERCPU_HASH`,
//!   `LRU_HASH`, `RINGBUF`, etc.), resolving Clang unlinked DATASEC offsets
//!   from ELF symbols and rejecting unsupported non-zero map pinning
//! - Auto-attached TGID process tracking (`.falsim.tracked_tgids`,
//!   `JobEbpf.track_procs`, and `__falsim_proc_bit.<name>`) across `exec`,
//!   `fork`, thread `comm` renames, and thread-group `exit`
//! - BPF-to-BPF subprogram calls (`BPF_PSEUDO_CALL`, both relocated and
//!   unrelocated same-section static calls) and callback references
//!   (`BPF_PSEUDO_FUNC`), appending only called `STT_FUNC` bodies transitively
//! - Standard `.BTF` + `.BTF.ext` CO-RE relocations (`core_relo`, including
//!   aligned bitfield storage ranges, structural `TYPE_MATCHES`, width-adjusted
//!   direct memory loads, array bounds checks, and wide `LD_IMM64` poisoning)
//!   plus Falsim load-time BTF intrinsics (`__falsim_btf.offset.*`,
//!   `__falsim_btf.field_size.*`, `__falsim_btf.field_exists.*`,
//!   `__falsim_btf.type_size.*`, `__falsim_btf.type_exists.*`)
//! - `R_BPF_64_64` map/value relocations and `R_BPF_64_32` kfunc/subprog calls
//! - `R_FALSIM_FEXIT_RETVAL` (240) dynamic `fexit` `retval()` `ctx[nargs * 8]`
//!   offset patching from `BTF_KIND_FUNC_PROTO`
//! - Graceful skipping of hooks whose kernel symbol or tracepoint is absent in
//!   the running kernel's BTF, with a deterministic summary log.

use std::collections::BTreeMap;
use std::ffi::CString;
use std::fs;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use falsim_init::JobEbpf;

type Result<T> = std::result::Result<T, String>;

const VMLINUX_BTF_PATH: &str = "/sys/kernel/btf/vmlinux";

// ELF64 constants.
const ELF_MAGIC: [u8; 4] = [0x7f, b'E', b'L', b'F'];
const ELFCLASS64: u8 = 2;
const ELFDATA2LSB: u8 = 1;
const ET_REL: u16 = 1;
const ET_EXEC: u16 = 2;
const ET_DYN: u16 = 3;
const EM_BPF: u16 = 247;
const PT_LOAD: u32 = 1;
const PF_X: u32 = 0x1;
const SHT_PROGBITS: u32 = 1;
const SHT_SYMTAB: u32 = 2;
#[cfg(test)]
const SHT_STRTAB: u32 = 3;
const SHT_RELA: u32 = 4;
const SHT_NOBITS: u32 = 8;
const SHT_REL: u32 = 9;
const SHT_DYNSYM: u32 = 11;
const SHF_EXECINSTR: u64 = 0x4;
const STT_FUNC: u8 = 2;
const STT_SECTION: u8 = 3;

const R_X86_64_RELATIVE: u32 = 8;
const R_AARCH64_RELATIVE: u32 = 1027;

const GO_PCLN_MAGIC_118: u32 = 0xffff_fff0;
const GO_PCLN_MAGIC_120: u32 = 0xffff_fff1;
const GO_MODDATA_BYTES: usize = 24 * 8;
const GO_MAX_CANDS: usize = 16;
const GO_MAX_NFUNC: u64 = 1_000_000;

const MAX_ELF_TABLE_BYTES: u64 = 64 * 1024 * 1024;
const MAX_ELF_PHDRS: usize = 512;
const MAX_ELF_SHDRS: usize = 8192;
const MAX_SYMLINK_HOPS: usize = 40;
const MAX_UPROBE_GLOB_MATCHES: usize = 128;
const MAX_UPROBE_GLOB_SINGLE_NAME_BYTES: usize = 4096;
const MAX_UPROBE_GLOB_NAME_BYTES: usize = 64 * 1024;
const MAX_PROBE_NAME_LEN: usize = 256;

// BPF relocation types.
const R_BPF_64_64: u32 = 1;
const R_BPF_64_32: u32 = 10;
/// Falsim-private relocation emitted by `falsim-core`'s eBPF compiler on
/// `fexit` `retval()` loads (`LDX_MEM DW dst, ctx, 0`) so `falsim-init` patches
/// `insn.off = nargs_slots * 8` dynamically from `/sys/kernel/btf/vmlinux`.
const R_FALSIM_FEXIT_RETVAL: u32 = 240;
/// Falsim-private relocation emitted by `falsim-core`'s eBPF compiler on
/// `LD_IMM64` loads inside glob uprobe hooks so `falsim-init` patches each
/// matched symbol's program to point at that symbol's NUL-terminated name in a
/// frozen `BPF_F_RDONLY_PROG` array map.
const R_FALSIM_UPROBE_SYM: u32 = 241;

// BPF instruction encodings and pseudo registers.
const BPF_LD: u8 = 0x00;
const BPF_LDX: u8 = 0x01;
const BPF_ST: u8 = 0x02;
const BPF_STX: u8 = 0x03;
const BPF_ALU: u8 = 0x04;
const BPF_JMP: u8 = 0x05;
const BPF_JMP32: u8 = 0x06;
const BPF_ALU64: u8 = 0x07;
const BPF_W: u8 = 0x00;
const BPF_H: u8 = 0x08;
const BPF_B: u8 = 0x10;
const BPF_DW: u8 = 0x18;
const BPF_IMM: u8 = 0x00;
const BPF_MEM: u8 = 0x60;
const BPF_K: u8 = 0x00;
const BPF_X: u8 = 0x08;
const BPF_ADD: u8 = 0x00;
const BPF_OR: u8 = 0x40;
const BPF_RSH: u8 = 0x70;
const BPF_MOV: u8 = 0xb0;
const BPF_JA: u8 = 0x00;
const BPF_JEQ: u8 = 0x10;
const BPF_JSGT: u8 = 0x60;
const BPF_JNE: u8 = 0x50;
const BPF_CALL: u8 = 0x80;
const BPF_EXIT: u8 = 0x90;

const BPF_PSEUDO_MAP_FD: u8 = 1;
const BPF_PSEUDO_MAP_VALUE: u8 = 2;
const BPF_PSEUDO_CALL: u8 = 1;
const BPF_PSEUDO_KFUNC_CALL: u8 = 2;
const BPF_PSEUDO_FUNC: u8 = 4;

// Linux BPF helper IDs used by auto-attached TGID tracker programs.
const BPF_FUNC_MAP_LOOKUP_ELEM: i32 = 1;
const BPF_FUNC_MAP_UPDATE_ELEM: i32 = 2;
const BPF_FUNC_MAP_DELETE_ELEM: i32 = 3;
const BPF_FUNC_GET_CURRENT_PID_TGID: i32 = 14;
const BPF_FUNC_GET_CURRENT_COMM: i32 = 16;
const BPF_FUNC_PROBE_READ_KERNEL: i32 = 113;

// Poison instruction helper ID matching libbpf CO-RE for unreachable missing fields.
const BPF_CORE_POISON_IMM: i32 = 0x0bad_2310;

// Linux UAPI BPF commands, types, and flags (64-bit little-endian).
const BPF_MAP_CREATE: libc::c_long = 0;
const BPF_MAP_UPDATE_ELEM: libc::c_long = 2;
const BPF_PROG_LOAD: libc::c_long = 5;
const BPF_RAW_TRACEPOINT_OPEN: libc::c_long = 17;
const BPF_MAP_FREEZE: libc::c_long = 22;

const BPF_MAP_TYPE_ARRAY: u32 = 2;
const BPF_MAP_TYPE_LRU_HASH: u32 = 9;
const BPF_ANY: u64 = 0;
const BPF_F_RDONLY_PROG: u32 = 1 << 7;

const BPF_PROG_TYPE_KPROBE: u32 = 2;
const BPF_PROG_TYPE_RAW_TRACEPOINT: u32 = 17;
const BPF_PROG_TYPE_TRACING: u32 = 26;
const BPF_TRACE_FENTRY: u32 = 24;
const BPF_TRACE_FEXIT: u32 = 25;

// Linux perf_event uprobe PMU ioctl and open constants.
const PERF_EVENT_IOC_ENABLE: libc::c_long = 0x2400;
const PERF_EVENT_IOC_SET_BPF: libc::c_long = 0x4004_2408;
const PERF_FLAG_FD_CLOEXEC: libc::c_ulong = 0x8;
const UPROBE_PMU_TYPE_PATH: &str = "/sys/bus/event_source/devices/uprobe/type";
const UPROBE_PMU_RETPROBE_FMT_PATH: &str = "/sys/bus/event_source/devices/uprobe/format/retprobe";

// BTF constants (`include/uapi/linux/btf.h`).
const BTF_MAGIC: u16 = 0xeb9f;
const BTF_VERSION: u8 = 1;
const BTF_KIND_INT: u32 = 1;
const BTF_KIND_PTR: u32 = 2;
const BTF_KIND_ARRAY: u32 = 3;
const BTF_KIND_STRUCT: u32 = 4;
const BTF_KIND_UNION: u32 = 5;
const BTF_KIND_ENUM: u32 = 6;
const BTF_KIND_FWD: u32 = 7;
const BTF_KIND_TYPEDEF: u32 = 8;
const BTF_KIND_VOLATILE: u32 = 9;
const BTF_KIND_CONST: u32 = 10;
const BTF_KIND_RESTRICT: u32 = 11;
const BTF_KIND_FUNC: u32 = 12;
const BTF_KIND_FUNC_PROTO: u32 = 13;
const BTF_KIND_VAR: u32 = 14;
const BTF_KIND_DATASEC: u32 = 15;
const BTF_KIND_FLOAT: u32 = 16;
const BTF_KIND_DECL_TAG: u32 = 17;
const BTF_KIND_TYPE_TAG: u32 = 18;
const BTF_KIND_ENUM64: u32 = 19;

// CO-RE relocation kinds (`include/uapi/linux/bpf.h`).
const BPF_CORE_FIELD_BYTE_OFFSET: u32 = 0;
const BPF_CORE_FIELD_BYTE_SIZE: u32 = 1;
const BPF_CORE_FIELD_EXISTS: u32 = 2;
const BPF_CORE_FIELD_SIGNED: u32 = 3;
const BPF_CORE_FIELD_LSHIFT_U64: u32 = 4;
const BPF_CORE_FIELD_RSHIFT_U64: u32 = 5;
const BPF_CORE_TYPE_ID_LOCAL: u32 = 6;
const BPF_CORE_TYPE_ID_TARGET: u32 = 7;
const BPF_CORE_TYPE_EXISTS: u32 = 8;
const BPF_CORE_TYPE_SIZE: u32 = 9;
const BPF_CORE_ENUMVAL_EXISTS: u32 = 10;
const BPF_CORE_ENUMVAL_VALUE: u32 = 11;
const BPF_CORE_TYPE_MATCHES: u32 = 12;

const TRACKED_TGIDS_SECTION: &str = ".falsim.tracked_tgids";
const MAX_TRACKED_PROCS: usize = 64;
const MAX_COMM_LEN: usize = 15;

/// RAII guard keeping all attached BPF links, programs, and maps open.
#[derive(Debug, Default)]
pub(crate) struct EbpfAttachments {
    links: Vec<libc::c_int>,
    progs: Vec<libc::c_int>,
    maps: Vec<libc::c_int>,
}

impl EbpfAttachments {
    pub(crate) fn empty() -> Self {
        Self::default()
    }
}

impl Drop for EbpfAttachments {
    fn drop(&mut self) {
        // Close links first so trampolines detach cleanly before progs/maps close.
        for fd in self
            .links
            .drain(..)
            .chain(self.progs.drain(..))
            .chain(self.maps.drain(..))
        {
            if fd >= 0 {
                // SAFETY: `fd` is an owned file descriptor created by `SYS_bpf`.
                unsafe { libc::close(fd) };
            }
        }
    }
}

/// Loads and attaches all configured node eBPF objects before spawning the job.
/// Returns immediately with zero syscalls when `objects` is empty.
pub(crate) fn load_and_attach(
    objects: &[JobEbpf],
    root: &str,
    swcount_active: bool,
) -> Result<EbpfAttachments> {
    if objects.is_empty() {
        return Ok(EbpfAttachments::empty());
    }

    let btf_bytes = fs::read(VMLINUX_BTF_PATH).map_err(|e| {
        format!(
            "ebpf requested, but reading {VMLINUX_BTF_PATH} failed (needs CONFIG_DEBUG_INFO_BTF): {e}"
        )
    })?;
    let btf = Btf::parse(&btf_bytes)?;

    let mut guards = EbpfAttachments::default();
    let mut attached_count = 0usize;
    let mut skipped_hooks: Vec<String> = Vec::new();

    for obj in objects {
        let elf = fs::read(&obj.path)
            .map_err(|e| format!("reading ebpf object {:?} ({}): {e}", obj.name, obj.path))?;
        load_object(
            &obj.name,
            &obj.track_procs,
            &elf,
            &btf,
            root,
            swcount_active,
            &mut guards,
            &mut attached_count,
            &mut skipped_hooks,
        )?;
    }

    if skipped_hooks.is_empty() {
        eprintln!("falsim-init: ebpf attached {attached_count} hook(s)");
    } else {
        eprintln!(
            "falsim-init: ebpf attached {attached_count} hook(s) (skipped {}: {})",
            skipped_hooks.len(),
            skipped_hooks.join(", ")
        );
    }

    Ok(guards)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum MapRelocKind {
    /// Global data section (`.rodata*`, `.data*`, `.bss*`): `BPF_PSEUDO_MAP_VALUE`.
    SectionData,
    /// Named BPF map (`maps`, `.maps`, `.falsim.tracked_tgids`): `BPF_PSEUDO_MAP_FD`.
    MapFd,
}

#[derive(Clone, Copy, Debug)]
struct LoadedMap {
    shndx: usize,
    offset: u64,
    kind: MapRelocKind,
    fd: libc::c_int,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct MapDef {
    name: String,
    offset: u64,
    map_type: u32,
    key_size: u32,
    value_size: u32,
    max_entries: u32,
    map_flags: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AttachKind<'a> {
    Fentry(&'a str),
    Fexit(&'a str),
    RawTp(&'a str),
    Uprobe { path: &'a str, target: &'a str },
    Uretprobe { path: &'a str, target: &'a str },
}

fn parse_uprobe_spec(rest: &str) -> Option<(&str, &str)> {
    let (path, target) = rest.split_once(':')?;
    let trimmed = path.trim_start_matches('/');
    // Accept both `/usr/bin/app` (declarative/libbpf form) and `usr/bin/app`
    // (Aya 0.4 `#[uprobe]` strips the leading slash from section names).
    // Reject empty paths, relative dot prefixes, and NUL/control bytes.
    if trimmed.is_empty()
        || path.starts_with('.')
        || target.is_empty()
        || path.bytes().any(|b| b < 0x20 || b == 0x7f)
        || target.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return None;
    }
    Some((path, target))
}

fn parse_section_attach(sec_name: &str) -> Option<AttachKind<'_>> {
    if let Some(func) = sec_name.strip_prefix("fentry/")
        && !func.is_empty()
    {
        return Some(AttachKind::Fentry(func));
    }
    if let Some(func) = sec_name.strip_prefix("fexit/")
        && !func.is_empty()
    {
        return Some(AttachKind::Fexit(func));
    }
    if let Some(tp) = sec_name
        .strip_prefix("raw_tp/")
        .or_else(|| sec_name.strip_prefix("raw_tracepoint/"))
        && !tp.is_empty()
    {
        return Some(AttachKind::RawTp(tp));
    }
    if let Some(rest) = sec_name.strip_prefix("uprobe/")
        && let Some((path, target)) = parse_uprobe_spec(rest)
    {
        return Some(AttachKind::Uprobe { path, target });
    }
    if let Some(rest) = sec_name.strip_prefix("uretprobe/")
        && let Some((path, target)) = parse_uprobe_spec(rest)
    {
        return Some(AttachKind::Uretprobe { path, target });
    }
    None
}

fn validate_tracked_proc(name: &str) -> Result<()> {
    if name.is_empty() || name.len() > MAX_COMM_LEN || name.contains('\0') {
        return Err(format!(
            "tracked process comm {name:?} must be 1..={MAX_COMM_LEN} bytes without NUL"
        ));
    }
    Ok(())
}

/// Collects all tracked process names for an object from both `JobEbpf.track_procs`
/// and any `__falsim_proc_bit.<name>` undefined symbols in `.symtab`.
fn collect_tracked_procs(
    configured: &[String],
    parsed: &Elf64Object<'_>,
) -> Result<Vec<String>> {
    let mut procs: Vec<String> = Vec::new();
    let mut push_unique = |raw: &str| -> Result<()> {
        validate_tracked_proc(raw)?;
        if !procs.iter().any(|p| p == raw) {
            if procs.len() >= MAX_TRACKED_PROCS {
                return Err(format!(
                    "too many tracked processes (max {MAX_TRACKED_PROCS})"
                ));
            }
            procs.push(raw.to_string());
        }
        Ok(())
    };

    for p in configured {
        push_unique(p)?;
    }
    for sym in &parsed.syms {
        if sym.st_shndx == 0 {
            let name = parsed.sym_name(sym);
            if let Some(proc_name) = name.strip_prefix("__falsim_proc_bit.") {
                push_unique(proc_name)?;
            }
        }
    }
    Ok(procs)
}

/// Validates all ELF `SHT_REL` entries targeting executable sections and all
/// `.BTF.ext` CO-RE relocations against full section bounds before segment
/// filtering so out-of-section relocations can never be silently dropped.
fn validate_relocation_bounds(
    label: &str,
    parsed: &Elf64Object<'_>,
    core_relos: &[SectionCoreRelos<'_>],
) -> Result<()> {
    for rel_sh in &parsed.shdrs {
        if rel_sh.sh_type != SHT_REL {
            continue;
        }
        let target_shndx = rel_sh.sh_info as usize;
        let Some(target_sh) = parsed.shdrs.get(target_shndx) else {
            return Err(format!(
                "ebpf object {label:?}: SHT_REL targets out-of-range section {target_shndx}"
            ));
        };
        if target_sh.sh_type != SHT_PROGBITS || (target_sh.sh_flags & SHF_EXECINSTR) == 0 {
            continue;
        }
        let target_name = parsed.shstr(target_sh.sh_name);
        if !target_sh.sh_size.is_multiple_of(8) {
            return Err(format!(
                "ebpf object {label:?}: executable section {target_name:?} size {} not a multiple of 8",
                target_sh.sh_size
            ));
        }
        let rel_bytes = parsed
            .section_bytes(rel_sh)
            .map_err(|e| format!("ebpf object {label:?}: rel for {target_name:?}: {e}"))?;
        if !rel_bytes.len().is_multiple_of(16) {
            return Err(format!(
                "ebpf object {label:?}: malformed SHT_REL size {} for {target_name:?}",
                rel_bytes.len()
            ));
        }
        for chunk in rel_bytes.as_chunks::<16>().0 {
            let r_offset = read_u64(chunk, 0);
            let r_info = read_u64(chunk, 8);
            let rtype = (r_info & 0xffff_ffff) as u32;
            if !r_offset.is_multiple_of(8) {
                return Err(format!(
                    "ebpf object {label:?}: unaligned reloc offset {r_offset} in {target_name:?}"
                ));
            }
            if r_offset >= target_sh.sh_size {
                return Err(format!(
                    "ebpf object {label:?}: reloc offset {r_offset} out of range (size {}) in {target_name:?}",
                    target_sh.sh_size
                ));
            }
            if rtype == R_BPF_64_64 && r_offset + 8 >= target_sh.sh_size {
                return Err(format!(
                    "ebpf object {label:?}: R_BPF_64_64 at last instruction of {target_name:?}"
                ));
            }
        }
    }

    for sec_relo in core_relos {
        let Some((_, target_sh)) = parsed.find_section(sec_relo.sec_name) else {
            return Err(format!(
                "ebpf object {label:?}: .BTF.ext CO-RE references unknown section {:?}",
                sec_relo.sec_name
            ));
        };
        if target_sh.sh_type != SHT_PROGBITS || (target_sh.sh_flags & SHF_EXECINSTR) == 0 {
            return Err(format!(
                "ebpf object {label:?}: .BTF.ext CO-RE references non-executable section {:?}",
                sec_relo.sec_name
            ));
        }
        if !target_sh.sh_size.is_multiple_of(8) {
            return Err(format!(
                "ebpf object {label:?}: CO-RE target section {:?} size {} not a multiple of 8",
                sec_relo.sec_name, target_sh.sh_size
            ));
        }
        for relo in &sec_relo.relos {
            let off = relo.insn_off as u64;
            if !off.is_multiple_of(8) || off >= target_sh.sh_size {
                return Err(format!(
                    "ebpf object {label:?}: CO-RE insn_off {off} out of range (size {}) in {:?}",
                    target_sh.sh_size, sec_relo.sec_name
                ));
            }
        }
    }

    Ok(())
}

#[allow(
    clippy::too_many_arguments,
    reason = "loader threads parsed object, BTF, job root, swcount state, and attachment accumulators"
)]
fn load_object(
    label: &str,
    configured_track_procs: &[String],
    elf: &[u8],
    btf: &Btf<'_>,
    root: &str,
    swcount_active: bool,
    guards: &mut EbpfAttachments,
    attached_count: &mut usize,
    skipped_hooks: &mut Vec<String>,
) -> Result<()> {
    let parsed = Elf64Object::parse(elf).map_err(|e| format!("ebpf object {label:?}: {e}"))?;

    // Parse optional object `.BTF` and `.BTF.ext` sections up front so malformed
    // BTF or CO-RE metadata fails closed before any kernel map is created.
    let obj_btf = match parsed.find_section(".BTF") {
        Some((_, sh)) if sh.sh_size > 0 => {
            let data = parsed
                .section_bytes(sh)
                .map_err(|e| format!("ebpf object {label:?}: .BTF: {e}"))?;
            Some(Btf::parse(data).map_err(|e| format!("ebpf object {label:?}: .BTF: {e}"))?)
        }
        _ => None,
    };
    let core_relos = match parsed.find_section(".BTF.ext") {
        Some((_, sh)) if sh.sh_size > 0 => {
            let data = parsed
                .section_bytes(sh)
                .map_err(|e| format!("ebpf object {label:?}: .BTF.ext: {e}"))?;
            let Some(ref ob) = obj_btf else {
                return Err(format!(
                    "ebpf object {label:?}: .BTF.ext present without .BTF section"
                ));
            };
            parse_btf_ext_core_relos(data, ob)
                .map_err(|e| format!("ebpf object {label:?}: .BTF.ext: {e}"))?
        }
        _ => Vec::new(),
    };

    validate_relocation_bounds(label, &parsed, &core_relos)?;

    let tracked_procs = collect_tracked_procs(configured_track_procs, &parsed)
        .map_err(|e| format!("ebpf object {label:?}: {e}"))?;

    // 1. Create BPF maps for `.rodata*`, `.data*`, `.bss*`, `maps`, `.maps`,
    //    and `.falsim.tracked_tgids`.
    let mut maps: Vec<LoadedMap> = Vec::new();
    let mut tracked_section_shndx: Option<usize> = None;

    for (shndx, sh) in parsed.shdrs.iter().enumerate() {
        let sec_name = parsed.shstr(sh.sh_name);
        if sec_name == TRACKED_TGIDS_SECTION {
            tracked_section_shndx = Some(shndx);
            continue;
        }
        if sec_name == "maps" && sh.sh_size > 0 {
            let defs = parse_legacy_maps_section(&parsed, shndx, sh)
                .map_err(|e| format!("ebpf object {label:?}: section \"maps\": {e}"))?;
            for def in defs {
                let fd = create_bpf_map(&def)
                    .map_err(|e| format!("ebpf object {label:?}: map {:?}: {e}", def.name))?;
                guards.maps.push(fd);
                maps.push(LoadedMap {
                    shndx,
                    offset: def.offset,
                    kind: MapRelocKind::MapFd,
                    fd,
                });
            }
            continue;
        }
        if sec_name == ".maps" && sh.sh_size > 0 {
            let Some(ref ob) = obj_btf else {
                return Err(format!(
                    "ebpf object {label:?}: BTF-defined \".maps\" section requires .BTF"
                ));
            };
            let defs = parse_btf_maps_section(&parsed, shndx, ob)
                .map_err(|e| format!("ebpf object {label:?}: section \".maps\": {e}"))?;
            for def in defs {
                let fd = create_bpf_map(&def)
                    .map_err(|e| format!("ebpf object {label:?}: .maps {:?}: {e}", def.name))?;
                guards.maps.push(fd);
                maps.push(LoadedMap {
                    shndx,
                    offset: def.offset,
                    kind: MapRelocKind::MapFd,
                    fd,
                });
            }
            continue;
        }

        let is_rodata = sec_name == ".rodata" || sec_name.starts_with(".rodata.");
        let is_data = sec_name == ".data" || sec_name.starts_with(".data.");
        let is_bss = sec_name == ".bss" || sec_name.starts_with(".bss.");
        if !is_rodata && !is_data && !is_bss {
            continue;
        }
        let size = u32::try_from(sh.sh_size)
            .map_err(|_| format!("ebpf object {label:?}: section {sec_name:?} too large"))?;
        let data = if is_bss || sh.sh_type == SHT_NOBITS {
            None
        } else {
            Some(
                parsed
                    .section_bytes(sh)
                    .map_err(|e| format!("ebpf object {label:?}: {sec_name:?}: {e}"))?,
            )
        };
        let fd = create_section_map(data, size, is_rodata)
            .map_err(|e| format!("ebpf object {label:?}: map {sec_name:?}: {e}"))?;
        guards.maps.push(fd);
        maps.push(LoadedMap {
            shndx,
            offset: 0,
            kind: MapRelocKind::SectionData,
            fd,
        });
    }

    // Create and attach auto-managed TGID tracker when configured or referenced.
    if tracked_section_shndx.is_some() || !tracked_procs.is_empty() {
        let max_entries = if tracked_procs.is_empty() { 64 } else { 4096 };
        let def = MapDef {
            name: "falsim_tgids".into(),
            offset: 0,
            map_type: BPF_MAP_TYPE_LRU_HASH,
            key_size: 4,
            value_size: 8,
            max_entries,
            map_flags: 0,
        };
        let tracked_fd = create_bpf_map(&def)
            .map_err(|e| format!("ebpf object {label:?}: tracked TGID map: {e}"))?;
        guards.maps.push(tracked_fd);

        if let Some(shndx) = tracked_section_shndx {
            maps.push(LoadedMap {
                shndx,
                offset: 0,
                kind: MapRelocKind::MapFd,
                fd: tracked_fd,
            });
        }

        if !tracked_procs.is_empty() {
            attach_tgid_tracker(label, tracked_fd, &tracked_procs, btf, guards)?;
        }
    }

    // 2. Load and attach every fentry/, fexit/, and raw_tp/ program section.
    for (shndx, sh) in parsed.shdrs.iter().enumerate() {
        if sh.sh_type != SHT_PROGBITS || sh.sh_size == 0 {
            continue;
        }
        let sec_name = parsed.shstr(sh.sh_name);
        let Some(attach) = parse_section_attach(sec_name) else {
            continue;
        };
        if !sh.sh_size.is_multiple_of(8) {
            return Err(format!(
                "ebpf object {label:?}: section {sec_name:?} size {} not a multiple of 8",
                sh.sh_size
            ));
        }

        let (prog_type, expected_attach_type, attach_btf_id, fexit_func_info) = match attach {
            AttachKind::Fentry(func) => match btf.find_func(func) {
                Some(info) => (BPF_PROG_TYPE_TRACING, BPF_TRACE_FENTRY, info.btf_id, None),
                None => {
                    skipped_hooks.push(sec_name.to_string());
                    continue;
                }
            },
            AttachKind::Fexit(func) => match btf.find_func(func) {
                Some(info) => (
                    BPF_PROG_TYPE_TRACING,
                    BPF_TRACE_FEXIT,
                    info.btf_id,
                    Some((func, info)),
                ),
                None => {
                    skipped_hooks.push(sec_name.to_string());
                    continue;
                }
            },
            AttachKind::RawTp(_) => (BPF_PROG_TYPE_RAW_TRACEPOINT, 0, 0, None),
            AttachKind::Uprobe { path, target } | AttachKind::Uretprobe { path, target } => {
                if swcount_active {
                    return Err(format!(
                        "ebpf object {label:?}: {sec_name:?}: userspace uprobes are incompatible with ARM64 software branch counting (swcount); run with --clock exits"
                    ));
                }
                let is_retprobe = matches!(attach, AttachKind::Uretprobe { .. });
                let is_glob = is_uprobe_glob(target);
                let Some(resolved_path) = resolve_path_in_root(root, path)
                    .map_err(|e| format!("ebpf object {label:?}: resolving {sec_name:?}: {e}"))?
                else {
                    if is_glob {
                        return Err(format!(
                            "ebpf object {label:?}: {sec_name:?}: uprobe glob {target:?} matched 0 symbols: binary {path:?} not found"
                        ));
                    }
                    skipped_hooks.push(sec_name.to_string());
                    continue;
                };
                let Some((pinned_file, resolved_matches)) =
                    open_and_resolve_uprobes(&resolved_path, target).map_err(|e| {
                        format!("ebpf object {label:?}: resolving {sec_name:?}: {e}")
                    })?
                else {
                    skipped_hooks.push(sec_name.to_string());
                    continue;
                };

                if section_uses_uprobe_sym(&parsed, shndx) {
                    let mut sym_rodata: Vec<u8> = Vec::new();
                    let mut sym_offsets: Vec<u32> = Vec::with_capacity(resolved_matches.len());
                    for m in &resolved_matches {
                        if m.name.is_empty()
                            || m.name.len() > MAX_PROBE_NAME_LEN
                            || m.name.contains('\0')
                        {
                            return Err(format!(
                                "ebpf object {label:?}: {sec_name:?}: matched symbol {:?} ({} bytes) exceeds {MAX_PROBE_NAME_LEN}-byte probe name limit; narrow the glob or set an explicit shorter probe name",
                                m.name,
                                m.name.len()
                            ));
                        }
                        let off = u32::try_from(sym_rodata.len()).map_err(|_| {
                            format!("ebpf object {label:?}: {sec_name:?}: uprobe symbol table overflow")
                        })?;
                        sym_offsets.push(off);
                        sym_rodata.extend_from_slice(m.name.as_bytes());
                        sym_rodata.push(0);
                    }
                    let rodata_size = u32::try_from(sym_rodata.len()).map_err(|_| {
                        format!("ebpf object {label:?}: {sec_name:?}: uprobe symbol table too large")
                    })?;
                    let sym_map_fd = create_section_map(Some(&sym_rodata), rodata_size, true)
                        .map_err(|e| {
                            format!("ebpf object {label:?}: uprobe symbol rodata map for {sec_name:?}: {e}")
                        })?;
                    guards.maps.push(sym_map_fd);

                    for (m, sym_off) in resolved_matches.iter().zip(sym_offsets) {
                        let insns = relocate_program(
                            label,
                            &parsed,
                            shndx,
                            sec_name,
                            None,
                            Some((sym_map_fd, sym_off)),
                            &maps,
                            &tracked_procs,
                            btf,
                            obj_btf.as_ref(),
                            &core_relos,
                        )?;
                        let prog_name = sanitize_prog_name(&m.name);
                        let prog_fd = load_bpf_prog(
                            &insns,
                            BPF_PROG_TYPE_KPROBE,
                            0,
                            0,
                            &prog_name,
                        )
                        .map_err(|e| {
                            format!(
                                "ebpf object {label:?}: loading {sec_name:?} for {:?}: {e}",
                                m.name
                            )
                        })?;
                        guards.progs.push(prog_fd);
                        match attach_uprobe_prog(prog_fd, &resolved_path, m.offset, is_retprobe) {
                            Ok(link_fd) => {
                                guards.links.push(link_fd);
                                *attached_count += 1;
                            }
                            Err(AttachError::NotFound) if !is_glob => {
                                skipped_hooks.push(sec_name.to_string());
                            }
                            Err(AttachError::NotFound) => {
                                return Err(format!(
                                    "ebpf object {label:?}: attaching {sec_name:?} ({:?}+{:#x}): binary disappeared",
                                    m.name, m.offset
                                ));
                            }
                            Err(AttachError::Fatal(msg)) => {
                                return Err(format!(
                                    "ebpf object {label:?}: attaching {sec_name:?} ({:?}+{:#x}): {msg}",
                                    m.name, m.offset
                                ));
                            }
                        }
                    }
                } else {
                    let insns = relocate_program(
                        label,
                        &parsed,
                        shndx,
                        sec_name,
                        None,
                        None,
                        &maps,
                        &tracked_procs,
                        btf,
                        obj_btf.as_ref(),
                        &core_relos,
                    )?;
                    let prog_name = sanitize_prog_name(sec_name);
                    let prog_fd = load_bpf_prog(
                        &insns,
                        BPF_PROG_TYPE_KPROBE,
                        0,
                        0,
                        &prog_name,
                    )
                    .map_err(|e| format!("ebpf object {label:?}: loading {sec_name:?}: {e}"))?;
                    guards.progs.push(prog_fd);

                    for m in &resolved_matches {
                        match attach_uprobe_prog(prog_fd, &resolved_path, m.offset, is_retprobe) {
                            Ok(link_fd) => {
                                guards.links.push(link_fd);
                                *attached_count += 1;
                            }
                            Err(AttachError::NotFound) if !is_glob => {
                                skipped_hooks.push(sec_name.to_string());
                            }
                            Err(AttachError::NotFound) => {
                                return Err(format!(
                                    "ebpf object {label:?}: attaching {sec_name:?} ({:?}+{:#x}): binary disappeared",
                                    m.name, m.offset
                                ));
                            }
                            Err(AttachError::Fatal(msg)) => {
                                return Err(format!(
                                    "ebpf object {label:?}: attaching {sec_name:?} ({:?}+{:#x}): {msg}",
                                    m.name, m.offset
                                ));
                            }
                        }
                    }
                }
                drop(pinned_file);
                continue;
            }
        };

        let insns = relocate_program(
            label,
            &parsed,
            shndx,
            sec_name,
            fexit_func_info,
            None,
            &maps,
            &tracked_procs,
            btf,
            obj_btf.as_ref(),
            &core_relos,
        )?;

        let prog_name = sanitize_prog_name(sec_name);
        let prog_fd = load_bpf_prog(
            &insns,
            prog_type,
            expected_attach_type,
            attach_btf_id,
            &prog_name,
        )
        .map_err(|e| format!("ebpf object {label:?}: loading {sec_name:?}: {e}"))?;
        guards.progs.push(prog_fd);

        let attach_res = match attach {
            AttachKind::Fentry(_) | AttachKind::Fexit(_) => attach_tracing_prog(prog_fd),
            AttachKind::RawTp(tp) => attach_raw_tp_prog(prog_fd, tp),
            AttachKind::Uprobe { .. } | AttachKind::Uretprobe { .. } => {
                unreachable!("uprobe sections attach and continue above")
            }
        };
        match attach_res {
            Ok(link_fd) => {
                guards.links.push(link_fd);
                *attached_count += 1;
            }
            Err(AttachError::NotFound) => {
                skipped_hooks.push(sec_name.to_string());
            }
            Err(AttachError::Fatal(msg)) => {
                return Err(format!(
                    "ebpf object {label:?}: attaching {sec_name:?}: {msg}"
                ));
            }
        }
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// Program relocation, BPF-to-BPF subprogram linking, CO-RE, and BTF intrinsics.
// ---------------------------------------------------------------------------

#[derive(Clone, Copy)]
struct CodeSegment {
    shndx: usize,
    byte_start: u64,
    byte_end: u64,
    out_base_insn: usize,
}

fn section_uses_uprobe_sym(parsed: &Elf64Object<'_>, shndx: usize) -> bool {
    for rel_sh in &parsed.shdrs {
        if rel_sh.sh_type != SHT_REL || rel_sh.sh_info as usize != shndx {
            continue;
        }
        let Ok(rel_bytes) = parsed.section_bytes(rel_sh) else {
            continue;
        };
        for chunk in rel_bytes.as_chunks::<16>().0 {
            let r_info = read_u64(chunk, 8);
            let rtype = (r_info & 0xffff_ffff) as u32;
            if rtype == R_FALSIM_UPROBE_SYM {
                return true;
            }
        }
    }
    false
}

#[allow(
    clippy::too_many_arguments,
    reason = "relocation pass threads parsed ELF, BTF, map table, uprobe symbol map, and CO-RE inputs"
)]
fn relocate_program(
    label: &str,
    parsed: &Elf64Object<'_>,
    entry_shndx: usize,
    entry_sec_name: &str,
    fexit_func_info: Option<(&str, BtfFuncInfo)>,
    uprobe_sym: Option<(libc::c_int, u32)>,
    maps: &[LoadedMap],
    tracked_procs: &[String],
    vmlinux_btf: &Btf<'_>,
    obj_btf: Option<&Btf<'_>>,
    core_relos: &[SectionCoreRelos<'_>],
) -> Result<Vec<BpfInsn>> {
    let entry_sh = &parsed.shdrs[entry_shndx];
    let raw_code = parsed
        .section_bytes(entry_sh)
        .map_err(|e| format!("ebpf object {label:?}: {entry_sec_name:?}: {e}"))?;
    let mut insns = decode_insns(raw_code);

    let mut segments = vec![CodeSegment {
        shndx: entry_shndx,
        byte_start: 0,
        byte_end: entry_sh.sh_size,
        out_base_insn: 0,
    }];

    let mut seg_cursor = 0usize;
    while seg_cursor < segments.len() {
        let seg = segments[seg_cursor];
        let seg_sh = &parsed.shdrs[seg.shndx];
        let seg_name = parsed.shstr(seg_sh.sh_name);
        let seg_insn_len = ((seg.byte_end - seg.byte_start) / 8) as usize;
        let seg_end_insn = seg.out_base_insn + seg_insn_len;

        // 1. Apply CO-RE relocations targeting this code segment.
        if let Some(ob) = obj_btf {
            for sec_relo in core_relos {
                if sec_relo.sec_name != seg_name {
                    continue;
                }
                for relo in &sec_relo.relos {
                    let off = relo.insn_off as u64;
                    if off < seg.byte_start || off >= seg.byte_end {
                        continue;
                    }
                    let idx = seg.out_base_insn + ((off - seg.byte_start) / 8) as usize;
                    apply_core_relo(&mut insns, idx, seg_end_insn, relo, ob, vmlinux_btf).map_err(
                        |e| {
                            format!(
                                "ebpf object {label:?}: CO-RE relocation in {seg_name:?}+{off}: {e}"
                            )
                        },
                    )?;
                }
            }
        }

        // 2. Apply ELF SHT_REL entries targeting this code segment, tracking
        //    relocated CALL sites so step 3 only remaps unrelocated same-section
        //    BPF_PSEUDO_CALL instructions.
        let mut relocated_calls: Vec<u64> = Vec::new();
        for rel_sh in &parsed.shdrs {
            if rel_sh.sh_type != SHT_REL || rel_sh.sh_info as usize != seg.shndx {
                continue;
            }
            let rel_bytes = parsed
                .section_bytes(rel_sh)
                .map_err(|e| format!("ebpf object {label:?}: rel for {seg_name:?}: {e}"))?;
            for chunk in rel_bytes.as_chunks::<16>().0 {
                let r_offset = read_u64(chunk, 0);
                if r_offset < seg.byte_start || r_offset >= seg.byte_end {
                    continue;
                }
                let r_info = read_u64(chunk, 8);
                let sym_idx = (r_info >> 32) as usize;
                let rtype = (r_info & 0xffff_ffff) as u32;
                let idx = seg.out_base_insn + ((r_offset - seg.byte_start) / 8) as usize;
                if idx >= seg_end_insn || idx >= insns.len() {
                    return Err(format!(
                        "ebpf object {label:?}: reloc insn index {idx} out of range in {seg_name:?}"
                    ));
                }

                match rtype {
                    R_BPF_64_64 => {
                        if idx + 1 >= seg_end_insn {
                            return Err(format!(
                                "ebpf object {label:?}: R_BPF_64_64 at last instruction in {seg_name:?}"
                            ));
                        }
                        let sym = parsed.sym(sym_idx).ok_or_else(|| {
                            format!(
                                "ebpf object {label:?}: sym index {sym_idx} out of range in {seg_name:?}"
                            )
                        })?;
                        let target_shndx = sym.st_shndx as usize;
                        if let Some(m) = find_loaded_map(maps, target_shndx, sym, insns[idx].imm) {
                            match m.kind {
                                MapRelocKind::SectionData => {
                                    let off = (insns[idx].imm as u32)
                                        .wrapping_add(sym.st_value as u32);
                                    insns[idx].set_src_reg(BPF_PSEUDO_MAP_VALUE);
                                    insns[idx].imm = m.fd;
                                    insns[idx + 1].imm = off as i32;
                                }
                                MapRelocKind::MapFd => {
                                    insns[idx].set_src_reg(BPF_PSEUDO_MAP_FD);
                                    insns[idx].imm = m.fd;
                                    insns[idx + 1].imm = 0;
                                }
                            }
                        } else if let Some(target_sh) = parsed.shdrs.get(target_shndx)
                            && target_sh.sh_type == SHT_PROGBITS
                            && (target_sh.sh_flags & SHF_EXECINSTR) != 0
                        {
                            // Callback function pointer (`BPF_PSEUDO_FUNC`).
                            let target_byte_off = sym
                                .st_value
                                .wrapping_add((insns[idx].imm as u32) as u64);
                            if !target_byte_off.is_multiple_of(8)
                                || target_byte_off >= target_sh.sh_size
                            {
                                return Err(format!(
                                    "ebpf object {label:?}: BPF_PSEUDO_FUNC target offset {target_byte_off} out of range in {seg_name:?}"
                                ));
                            }
                            let target_insn = resolve_subprog_target(
                                label,
                                parsed,
                                target_shndx,
                                target_byte_off,
                                &mut insns,
                                &mut segments,
                            )?;
                            let rel = compute_rel_call_imm(idx, target_insn, label, seg_name)?;
                            insns[idx].set_src_reg(BPF_PSEUDO_FUNC);
                            insns[idx].imm = rel;
                            insns[idx + 1].imm = 0;
                        } else {
                            let target_sec = parsed
                                .shdrs
                                .get(target_shndx)
                                .map(|s| parsed.shstr(s.sh_name))
                                .unwrap_or("<invalid>");
                            return Err(format!(
                                "ebpf object {label:?}: missing BPF map for section {target_shndx} ({target_sec:?}, off={}) referenced by {seg_name:?}",
                                sym.st_value
                            ));
                        }
                    }
                    R_BPF_64_32 => {
                        relocated_calls.push(r_offset);
                        let sym = parsed.sym(sym_idx).ok_or_else(|| {
                            format!(
                                "ebpf object {label:?}: sym index {sym_idx} out of range in {seg_name:?}"
                            )
                        })?;
                        if sym.st_shndx == 0 {
                            let sname = parsed.sym_name(sym);
                            if let Some(imm) = resolve_falsim_intrinsic(
                                sname,
                                vmlinux_btf,
                                tracked_procs,
                            )
                            .map_err(|e| {
                                format!(
                                    "ebpf object {label:?}: intrinsic {sname:?} in {seg_name:?}: {e}"
                                )
                            })? {
                                // Rewrite CALL in-place into `mov64 r0, imm`.
                                insns[idx] = BpfInsn {
                                    code: BPF_ALU64 | BPF_MOV | BPF_K,
                                    regs: 0,
                                    off: 0,
                                    imm,
                                };
                            } else {
                                let kfunc = vmlinux_btf.find_func(sname).ok_or_else(|| {
                                    format!(
                                        "ebpf object {label:?}: kfunc {sname:?} not found in {VMLINUX_BTF_PATH} (needed by {seg_name:?})"
                                    )
                                })?;
                                insns[idx].set_src_reg(BPF_PSEUDO_KFUNC_CALL);
                                insns[idx].imm = kfunc.btf_id as i32;
                                insns[idx].off = 0;
                            }
                        } else {
                            // Relocated BPF-to-BPF subprogram call (`BPF_PSEUDO_CALL`).
                            let target_shndx = sym.st_shndx as usize;
                            let target_sh = parsed.shdrs.get(target_shndx).ok_or_else(|| {
                                format!(
                                    "ebpf object {label:?}: subprogram section {target_shndx} out of range in {seg_name:?}"
                                )
                            })?;
                            if target_sh.sh_type != SHT_PROGBITS
                                || (target_sh.sh_flags & SHF_EXECINSTR) == 0
                            {
                                return Err(format!(
                                    "ebpf object {label:?}: R_BPF_64_32 targets non-executable section {:?}",
                                    parsed.shstr(target_sh.sh_name)
                                ));
                            }
                            if !sym.st_value.is_multiple_of(8) {
                                return Err(format!(
                                    "ebpf object {label:?}: unaligned subprogram symbol offset {} in {seg_name:?}",
                                    sym.st_value
                                ));
                            }
                            let target_insn_in_sec =
                                (sym.st_value / 8) as i64 + (insns[idx].imm as i64 + 1);
                            if target_insn_in_sec < 0 {
                                return Err(format!(
                                    "ebpf object {label:?}: negative subprogram target insn {target_insn_in_sec} in {seg_name:?}"
                                ));
                            }
                            let target_byte_off = (target_insn_in_sec as u64)
                                .checked_mul(8)
                                .ok_or_else(|| {
                                    format!("ebpf object {label:?}: subprogram offset overflow")
                                })?;
                            if target_byte_off >= target_sh.sh_size {
                                return Err(format!(
                                    "ebpf object {label:?}: subprogram target offset {target_byte_off} out of range (size {})",
                                    target_sh.sh_size
                                ));
                            }

                            let target_insn = resolve_subprog_target(
                                label,
                                parsed,
                                target_shndx,
                                target_byte_off,
                                &mut insns,
                                &mut segments,
                            )?;
                            let rel = compute_rel_call_imm(idx, target_insn, label, seg_name)?;
                            insns[idx].set_src_reg(BPF_PSEUDO_CALL);
                            insns[idx].off = 0;
                            insns[idx].imm = rel;
                        }
                    }
                    R_FALSIM_FEXIT_RETVAL => {
                        let Some((func_name, func_info)) = fexit_func_info else {
                            return Err(format!(
                                "ebpf object {label:?}: retval() relocation in non-fexit section {entry_sec_name:?}"
                            ));
                        };
                        let retval_off = vmlinux_btf
                            .fexit_retval_offset(func_info)
                            .map_err(|e| format!("ebpf object {label:?}: fexit/{func_name}: {e}"))?;
                        insns[idx].off = retval_off;
                    }
                    R_FALSIM_UPROBE_SYM => {
                        if idx + 1 >= seg_end_insn {
                            return Err(format!(
                                "ebpf object {label:?}: R_FALSIM_UPROBE_SYM at last instruction in {seg_name:?}"
                            ));
                        }
                        let Some((sym_map_fd, sym_off)) = uprobe_sym else {
                            return Err(format!(
                                "ebpf object {label:?}: R_FALSIM_UPROBE_SYM relocation in non-uprobe section {entry_sec_name:?}"
                            ));
                        };
                        insns[idx].set_src_reg(BPF_PSEUDO_MAP_VALUE);
                        insns[idx].imm = sym_map_fd;
                        insns[idx + 1].imm = sym_off as i32;
                    }
                    other => {
                        return Err(format!(
                            "ebpf object {label:?}: unsupported BPF relocation type {other} in {seg_name:?}"
                        ));
                    }
                }
            }
        }

        // 3. Remap unrelocated same-section BPF_PSEUDO_CALL instructions (such
        //    as LLVM-resolved calls between static helpers inside `.text`).
        for i in 0..seg_insn_len {
            let orig_byte_off = seg.byte_start + (i as u64) * 8;
            if relocated_calls.contains(&orig_byte_off) {
                continue;
            }
            let idx = seg.out_base_insn + i;
            if insns[idx].code != (BPF_JMP | BPF_CALL) || insns[idx].src_reg() != BPF_PSEUDO_CALL {
                continue;
            }
            let orig_target_insn = ((orig_byte_off / 8) as i64) + 1 + (insns[idx].imm as i64);
            if orig_target_insn < 0 {
                return Err(format!(
                    "ebpf object {label:?}: negative unrelocated BPF_PSEUDO_CALL target {orig_target_insn} in {seg_name:?}"
                ));
            }
            let target_byte_off = (orig_target_insn as u64)
                .checked_mul(8)
                .ok_or_else(|| format!("ebpf object {label:?}: BPF_PSEUDO_CALL offset overflow"))?;
            if target_byte_off >= seg_sh.sh_size {
                return Err(format!(
                    "ebpf object {label:?}: unrelocated BPF_PSEUDO_CALL target {target_byte_off} out of range (size {}) in {seg_name:?}",
                    seg_sh.sh_size
                ));
            }
            let target_insn = resolve_subprog_target(
                label,
                parsed,
                seg.shndx,
                target_byte_off,
                &mut insns,
                &mut segments,
            )?;
            insns[idx].imm = compute_rel_call_imm(idx, target_insn, label, seg_name)?;
        }

        seg_cursor += 1;
    }

    Ok(insns)
}

fn find_loaded_map(
    maps: &[LoadedMap],
    target_shndx: usize,
    sym: &Elf64Sym,
    insn_imm: i32,
) -> Option<LoadedMap> {
    // Global data sections (`.rodata*`, `.data*`, `.bss*`) have one map per section.
    if let Some(m) = maps
        .iter()
        .find(|m| m.shndx == target_shndx && m.kind == MapRelocKind::SectionData)
    {
        return Some(*m);
    }
    // Named map sections (`maps`, `.maps`, `.falsim.tracked_tgids`) key by byte offset.
    let target_off = sym.st_value.wrapping_add((insn_imm as u32) as u64);
    maps.iter()
        .find(|m| {
            m.shndx == target_shndx && m.kind == MapRelocKind::MapFd && m.offset == target_off
        })
        .copied()
}

fn resolve_subprog_target(
    label: &str,
    parsed: &Elf64Object<'_>,
    target_shndx: usize,
    target_byte_off: u64,
    insns: &mut Vec<BpfInsn>,
    segments: &mut Vec<CodeSegment>,
) -> Result<usize> {
    // Check if an already-appended segment covers `(target_shndx, target_byte_off)`.
    for seg in segments.iter() {
        if seg.shndx == target_shndx
            && target_byte_off >= seg.byte_start
            && target_byte_off < seg.byte_end
        {
            return Ok(seg.out_base_insn + ((target_byte_off - seg.byte_start) / 8) as usize);
        }
    }

    let target_sh = &parsed.shdrs[target_shndx];
    let target_sec_name = parsed.shstr(target_sh.sh_name);
    if !target_sh.sh_size.is_multiple_of(8) {
        return Err(format!(
            "ebpf object {label:?}: subprogram section {target_sec_name:?} size {} not a multiple of 8",
            target_sh.sh_size
        ));
    }

    // Prefer appending only the exact `STT_FUNC` covering `target_byte_off` so
    // unused compiler builtins in `.text` (e.g. `memmove`) are never loaded.
    let (byte_start, byte_end) = parsed
        .find_func_bounds(target_shndx, target_byte_off, target_sh.sh_size)
        .unwrap_or((0, target_sh.sh_size));
    let raw = parsed
        .section_bytes(target_sh)
        .map_err(|e| format!("ebpf object {label:?}: subprogram {target_sec_name:?}: {e}"))?;
    let slice = raw
        .get(byte_start as usize..byte_end as usize)
        .ok_or_else(|| {
            format!("ebpf object {label:?}: subprogram slice {byte_start}..{byte_end} out of bounds")
        })?;
    let out_base_insn = insns.len();
    insns.extend(decode_insns(slice));
    segments.push(CodeSegment {
        shndx: target_shndx,
        byte_start,
        byte_end,
        out_base_insn,
    });
    Ok(out_base_insn + ((target_byte_off - byte_start) / 8) as usize)
}

fn compute_rel_call_imm(
    call_idx: usize,
    target_insn: usize,
    label: &str,
    seg_name: &str,
) -> Result<i32> {
    let delta = (target_insn as i64) - ((call_idx as i64) + 1);
    i32::try_from(delta).map_err(|_| {
        format!("ebpf object {label:?}: BPF subprogram call delta {delta} overflow in {seg_name:?}")
    })
}

/// Resolves Falsim load-time intrinsics (`__falsim_btf.*` and `__falsim_proc_bit.*`)
/// into immediate 32-bit values patched into `mov64 r0, imm`.
fn resolve_falsim_intrinsic(
    sym_name: &str,
    vmlinux_btf: &Btf<'_>,
    tracked_procs: &[String],
) -> Result<Option<i32>> {
    if let Some(proc_name) = sym_name.strip_prefix("__falsim_proc_bit.") {
        let idx = tracked_procs
            .iter()
            .position(|p| p == proc_name)
            .ok_or_else(|| format!("unregistered tracked process {proc_name:?}"))?;
        return Ok(Some(idx as i32));
    }
    if let Some(rest) = sym_name.strip_prefix("__falsim_btf.offset.") {
        let (ty, path) = rest
            .split_once('.')
            .ok_or_else(|| format!("expected <type>.<field> in {sym_name:?}"))?;
        let field = vmlinux_btf.resolve_field_path(ty, path)?;
        if field.bitfield_size != 0 || !field.bit_offset.is_multiple_of(8) {
            return Err(format!(
                "{ty}.{path} is a bitfield (bit_offset={}, bits={}); byte offset unavailable",
                field.bit_offset, field.bitfield_size
            ));
        }
        let byte_off = i32::try_from(field.bit_offset / 8)
            .map_err(|_| format!("byte offset overflow for {ty}.{path}"))?;
        return Ok(Some(byte_off));
    }
    if let Some(rest) = sym_name.strip_prefix("__falsim_btf.field_size.") {
        let (ty, path) = rest
            .split_once('.')
            .ok_or_else(|| format!("expected <type>.<field> in {sym_name:?}"))?;
        let field = vmlinux_btf.resolve_field_path(ty, path)?;
        let size = i32::try_from(field.byte_size)
            .map_err(|_| format!("byte size overflow for {ty}.{path}"))?;
        return Ok(Some(size));
    }
    if let Some(rest) = sym_name.strip_prefix("__falsim_btf.field_exists.") {
        let (ty, path) = rest
            .split_once('.')
            .ok_or_else(|| format!("expected <type>.<field> in {sym_name:?}"))?;
        return Ok(Some(i32::from(
            vmlinux_btf.resolve_field_path(ty, path).is_ok(),
        )));
    }
    if let Some(ty) = sym_name.strip_prefix("__falsim_btf.type_size.") {
        let tid = vmlinux_btf
            .find_named_type(ty)
            .ok_or_else(|| format!("kernel BTF type {ty:?} not found"))?;
        let size = vmlinux_btf
            .type_size(tid)
            .ok_or_else(|| format!("kernel BTF type {ty:?} has no known size"))?;
        let sz = i32::try_from(size)
            .map_err(|_| format!("byte size overflow for type {ty:?}"))?;
        return Ok(Some(sz));
    }
    if let Some(ty) = sym_name.strip_prefix("__falsim_btf.type_exists.") {
        return Ok(Some(i32::from(vmlinux_btf.find_named_type(ty).is_some())));
    }
    Ok(None)
}

// ---------------------------------------------------------------------------
// Map section parsing: legacy/Aya `maps` and BTF-defined `.maps`.
// ---------------------------------------------------------------------------

fn parse_legacy_maps_section(
    parsed: &Elf64Object<'_>,
    maps_shndx: usize,
    maps_sh: &Elf64Shdr,
) -> Result<Vec<MapDef>> {
    let bytes = parsed.section_bytes(maps_sh)?;
    let mut syms: Vec<&Elf64Sym> = parsed
        .syms
        .iter()
        .filter(|s| s.st_shndx as usize == maps_shndx && s.sym_type() != STT_SECTION)
        .collect();
    syms.sort_by_key(|s| s.st_value);

    if syms.is_empty() {
        return Err("maps section contains no map symbols".into());
    }

    let mut defs = Vec::with_capacity(syms.len());
    for (idx, sym) in syms.iter().enumerate() {
        let name = parsed.sym_name(sym);
        let off = usize::try_from(sym.st_value).map_err(|_| "map symbol offset overflow")?;
        let next_off = syms
            .get(idx + 1)
            .map(|next| usize::try_from(next.st_value).unwrap_or(bytes.len()))
            .unwrap_or(bytes.len());
        if idx > 0 && sym.st_value == syms[idx - 1].st_value {
            return Err(format!("duplicate map symbol offset {off} for {name:?}"));
        }

        // Standard `bpf_map_def` is 20 bytes (5 u32s) or 28 bytes in Aya (7 u32s
        // including `id` and `pinning`). Validate using symbol size when set.
        let rec_size = if sym.st_size > 0 {
            let sz = usize::try_from(sym.st_size).map_err(|_| "map symbol size overflow")?;
            if sz < 20 {
                return Err(format!(
                    "map {name:?} has truncated symbol size {sz} (need at least 20 bytes)"
                ));
            }
            sz
        } else {
            next_off.saturating_sub(off)
        };

        let rec_end = off
            .checked_add(rec_size)
            .ok_or_else(|| format!("map {name:?} range overflow"))?;
        if rec_size < 20 || rec_end > bytes.len() {
            return Err(format!(
                "map {name:?} at offset {off} (size {rec_size}) exceeds section size {}",
                bytes.len()
            ));
        }
        if rec_end > next_off {
            return Err(format!(
                "map {name:?} at offset {off}..{rec_end} overlaps next map at {next_off}"
            ));
        }

        let map_type = read_u32(bytes, off);
        let key_size = read_u32(bytes, off + 4);
        let value_size = read_u32(bytes, off + 8);
        let max_entries = read_u32(bytes, off + 12);
        let map_flags = read_u32(bytes, off + 16);
        if map_type == 0 {
            return Err(format!("map {name:?} has invalid map_type=0"));
        }
        if rec_size >= 28 {
            let pinning = read_u32(bytes, off + 24);
            if pinning != 0 {
                return Err(format!(
                    "map {name:?}: BPF map pinning (pinning={pinning}) is unsupported in falsim-init"
                ));
            }
        }
        defs.push(MapDef {
            name: name.to_string(),
            offset: sym.st_value,
            map_type,
            key_size,
            value_size,
            max_entries,
            map_flags,
        });
    }
    Ok(defs)
}

fn parse_btf_maps_section(
    parsed: &Elf64Object<'_>,
    dot_maps_shndx: usize,
    obj_btf: &Btf<'_>,
) -> Result<Vec<MapDef>> {
    let datasec = obj_btf
        .types
        .iter()
        .find(|t| t.kind == BTF_KIND_DATASEC && obj_btf.str_at(t.name_off) == ".maps")
        .ok_or_else(|| "missing BTF_KIND_DATASEC \".maps\" in object .BTF".to_string())?;

    let mut defs = Vec::with_capacity(datasec.vlen as usize);
    let mut seen_offsets: Vec<u64> = Vec::with_capacity(datasec.vlen as usize);

    for i in 0..datasec.vlen as usize {
        let off = datasec.payload_off + i * 12;
        if off + 12 > obj_btf.bytes.len() {
            return Err("truncated .maps DATASEC var_secinfo".into());
        }
        let var_id = read_u32(obj_btf.bytes, off);
        let raw_offset = read_u32(obj_btf.bytes, off + 4) as u64;
        let var = obj_btf
            .get_type(var_id)
            .filter(|t| t.kind == BTF_KIND_VAR)
            .ok_or_else(|| format!(".maps entry {i} type {var_id} is not BTF_KIND_VAR"))?;
        let map_name = obj_btf.str_at(var.name_off).to_string();

        // Clang leaves global VAR offsets at 0 in unlinked `.maps` DATASECs and
        // encodes actual offsets in `.symtab`. Resolve from matching ELF symbols
        // when present and reject ambiguous or conflicting entries.
        let matching_syms: Vec<&Elf64Sym> = parsed
            .syms
            .iter()
            .filter(|s| {
                s.st_shndx as usize == dot_maps_shndx
                    && s.sym_type() != STT_SECTION
                    && !map_name.is_empty()
                    && parsed.sym_name(s) == map_name
            })
            .collect();
        let var_offset = match matching_syms.as_slice() {
            [sym] => {
                if raw_offset != 0 && raw_offset != sym.st_value {
                    return Err(format!(
                        ".maps {map_name:?}: DATASEC offset {raw_offset} conflicts with ELF symbol offset {}",
                        sym.st_value
                    ));
                }
                sym.st_value
            }
            [] => raw_offset,
            _ => {
                return Err(format!(
                    ".maps {map_name:?}: ambiguous duplicate ELF symbols in .maps section"
                ));
            }
        };
        if seen_offsets.contains(&var_offset) {
            return Err(format!(
                ".maps {map_name:?}: duplicate resolved section offset {var_offset}"
            ));
        }
        seen_offsets.push(var_offset);

        let struct_id = obj_btf.resolve_modifiers(var.size_or_type);
        let st = obj_btf
            .get_type(struct_id)
            .filter(|t| t.kind == BTF_KIND_STRUCT)
            .ok_or_else(|| format!(".maps {map_name:?} type is not BTF_KIND_STRUCT"))?;

        let mut map_type = 0u32;
        let mut key_size = 0u32;
        let mut value_size = 0u32;
        let mut max_entries = 0u32;
        let mut map_flags = 0u32;

        for m in 0..st.vlen as usize {
            let moff = st.payload_off + m * 12;
            if moff + 12 > obj_btf.bytes.len() {
                return Err(format!("truncated BTF_KIND_STRUCT member in .maps {map_name:?}"));
            }
            let mname = obj_btf.str_at(read_u32(obj_btf.bytes, moff));
            let mtype = read_u32(obj_btf.bytes, moff + 4);
            match mname {
                "type" => {
                    map_type = obj_btf.decode_btf_uint_field(mtype).ok_or_else(|| {
                        format!(".maps {map_name:?}: invalid __uint(type, ...)")
                    })?;
                }
                "max_entries" => {
                    max_entries = obj_btf.decode_btf_uint_field(mtype).ok_or_else(|| {
                        format!(".maps {map_name:?}: invalid __uint(max_entries, ...)")
                    })?;
                }
                "key_size" => {
                    key_size = obj_btf.decode_btf_uint_field(mtype).ok_or_else(|| {
                        format!(".maps {map_name:?}: invalid __uint(key_size, ...)")
                    })?;
                }
                "value_size" => {
                    value_size = obj_btf.decode_btf_uint_field(mtype).ok_or_else(|| {
                        format!(".maps {map_name:?}: invalid __uint(value_size, ...)")
                    })?;
                }
                "map_flags" => {
                    map_flags = obj_btf.decode_btf_uint_field(mtype).ok_or_else(|| {
                        format!(".maps {map_name:?}: invalid __uint(map_flags, ...)")
                    })?;
                }
                "key" => {
                    let target = obj_btf.ptr_target(mtype).ok_or_else(|| {
                        format!(".maps {map_name:?}: __type(key, ...) must be a pointer")
                    })?;
                    key_size = obj_btf.type_size(target).ok_or_else(|| {
                        format!(".maps {map_name:?}: cannot determine __type(key, ...) size")
                    })?;
                }
                "value" => {
                    let target = obj_btf.ptr_target(mtype).ok_or_else(|| {
                        format!(".maps {map_name:?}: __type(value, ...) must be a pointer")
                    })?;
                    value_size = obj_btf.type_size(target).ok_or_else(|| {
                        format!(".maps {map_name:?}: cannot determine __type(value, ...) size")
                    })?;
                }
                "pinning" => {
                    let pin = obj_btf.decode_btf_uint_field(mtype).unwrap_or(0);
                    if pin != 0 {
                        return Err(format!(
                            ".maps {map_name:?}: BPF map pinning (pinning={pin}) is unsupported in falsim-init"
                        ));
                    }
                }
                _ => {}
            }
        }

        if map_type == 0 {
            return Err(format!(".maps {map_name:?}: missing __uint(type, ...)"));
        }
        defs.push(MapDef {
            name: map_name,
            offset: var_offset,
            map_type,
            key_size,
            value_size,
            max_entries,
            map_flags,
        });
    }
    Ok(defs)
}

// ---------------------------------------------------------------------------
// Auto-attached TGID tracker (`sched_process_exec`, `fork`, and `exit`).
// ---------------------------------------------------------------------------

fn comm_words(name: &str) -> (u64, u64) {
    let mut buf = [0u8; 16];
    let bytes = name.as_bytes();
    buf[..bytes.len()].copy_from_slice(bytes);
    let lo = u64::from_le_bytes(buf[0..8].try_into().expect("8 bytes"));
    let hi = u64::from_le_bytes(buf[8..16].try_into().expect("8 bytes"));
    (lo, hi)
}

fn push_ld_imm64(insns: &mut Vec<BpfInsn>, dst: u8, src: u8, lo: i32, hi: i32) {
    insns.push(BpfInsn {
        code: BPF_LD | BPF_DW | BPF_IMM,
        regs: (dst & 0x0f) | ((src & 0x0f) << 4),
        off: 0,
        imm: lo,
    });
    insns.push(BpfInsn {
        code: 0,
        regs: 0,
        off: 0,
        imm: hi,
    });
}

fn push_mov64_imm(insns: &mut Vec<BpfInsn>, dst: u8, imm: i32) {
    insns.push(BpfInsn {
        code: BPF_ALU64 | BPF_MOV | BPF_K,
        regs: dst & 0x0f,
        off: 0,
        imm,
    });
}

fn push_mov64_reg(insns: &mut Vec<BpfInsn>, dst: u8, src: u8) {
    insns.push(BpfInsn {
        code: BPF_ALU64 | BPF_MOV | BPF_X,
        regs: (dst & 0x0f) | ((src & 0x0f) << 4),
        off: 0,
        imm: 0,
    });
}

fn push_alu64_imm(insns: &mut Vec<BpfInsn>, op: u8, dst: u8, imm: i32) {
    insns.push(BpfInsn {
        code: BPF_ALU64 | op | BPF_K,
        regs: dst & 0x0f,
        off: 0,
        imm,
    });
}

fn push_call_helper(insns: &mut Vec<BpfInsn>, id: i32) {
    insns.push(BpfInsn {
        code: BPF_JMP | BPF_CALL,
        regs: 0,
        off: 0,
        imm: id,
    });
}

fn build_exec_tracker_insns(map_fd: libc::c_int, procs: &[String]) -> Vec<BpfInsn> {
    // Stack layout:
    //   [fp - 4]  : u32 tgid
    //   [fp - 16] : u64 proc_mask
    //   [fp - 32] : [u8; 16] comm
    let mut insns = Vec::new();

    // r0 = bpf_get_current_pid_tgid() >> 32; *(u32 *)(fp - 4) = r0
    push_call_helper(&mut insns, BPF_FUNC_GET_CURRENT_PID_TGID);
    push_alu64_imm(&mut insns, BPF_RSH, 0, 32);
    insns.push(BpfInsn {
        code: BPF_STX | BPF_W | BPF_MEM,
        regs: 10,
        off: -4,
        imm: 0,
    });

    // Zero comm[16] at [fp - 32 .. fp - 16] and call bpf_get_current_comm(fp - 32, 16).
    insns.push(BpfInsn {
        code: BPF_ST | BPF_DW | BPF_MEM,
        regs: 10,
        off: -32,
        imm: 0,
    });
    insns.push(BpfInsn {
        code: BPF_ST | BPF_DW | BPF_MEM,
        regs: 10,
        off: -24,
        imm: 0,
    });
    push_mov64_reg(&mut insns, 1, 10);
    push_alu64_imm(&mut insns, BPF_ADD, 1, -32);
    push_mov64_imm(&mut insns, 2, 16);
    push_call_helper(&mut insns, BPF_FUNC_GET_CURRENT_COMM);
    let comm_err_jmp = insns.len();
    insns.push(BpfInsn {
        code: BPF_JMP | BPF_JNE | BPF_K,
        regs: 0,
        off: 0,
        imm: 0,
    });

    // r6 = mask (0), r8 = comm[0..8], r9 = comm[8..16]
    push_mov64_imm(&mut insns, 6, 0);
    insns.push(BpfInsn {
        code: BPF_LDX | BPF_DW | BPF_MEM,
        regs: 8 | (10 << 4),
        off: -32,
        imm: 0,
    });
    insns.push(BpfInsn {
        code: BPF_LDX | BPF_DW | BPF_MEM,
        regs: 9 | (10 << 4),
        off: -24,
        imm: 0,
    });

    for (bit_idx, proc_name) in procs.iter().enumerate() {
        let (lo, hi) = comm_words(proc_name);
        push_ld_imm64(&mut insns, 1, 0, (lo as u32) as i32, ((lo >> 32) as u32) as i32);
        let j_ne1 = insns.len();
        insns.push(BpfInsn {
            code: BPF_JMP | BPF_JNE | BPF_X,
            regs: 8 | (1 << 4),
            off: 0,
            imm: 0,
        });
        push_ld_imm64(&mut insns, 1, 0, (hi as u32) as i32, ((hi >> 32) as u32) as i32);
        let j_ne2 = insns.len();
        insns.push(BpfInsn {
            code: BPF_JMP | BPF_JNE | BPF_X,
            regs: 9 | (1 << 4),
            off: 0,
            imm: 0,
        });
        let bit_mask = 1u64 << bit_idx;
        push_ld_imm64(
            &mut insns,
            1,
            0,
            (bit_mask as u32) as i32,
            ((bit_mask >> 32) as u32) as i32,
        );
        insns.push(BpfInsn {
            code: BPF_ALU64 | BPF_OR | BPF_X,
            regs: 6 | (1 << 4),
            off: 0,
            imm: 0,
        });
        let next_pos = insns.len();
        insns[j_ne1].off = (next_pos - j_ne1 - 1) as i16;
        insns[j_ne2].off = (next_pos - j_ne2 - 1) as i16;
    }

    // If r6 == 0 -> delete_elem; else update_elem.
    let j_del = insns.len();
    insns.push(BpfInsn {
        code: BPF_JMP | BPF_JEQ | BPF_K,
        regs: 6,
        off: 0,
        imm: 0,
    });

    // *(u64 *)(fp - 16) = r6
    insns.push(BpfInsn {
        code: BPF_STX | BPF_DW | BPF_MEM,
        regs: 10 | (6 << 4),
        off: -16,
        imm: 0,
    });
    push_ld_imm64(&mut insns, 1, BPF_PSEUDO_MAP_FD, map_fd, 0);
    push_mov64_reg(&mut insns, 2, 10);
    push_alu64_imm(&mut insns, BPF_ADD, 2, -4);
    push_mov64_reg(&mut insns, 3, 10);
    push_alu64_imm(&mut insns, BPF_ADD, 3, -16);
    push_mov64_imm(&mut insns, 4, BPF_ANY as i32);
    push_call_helper(&mut insns, BPF_FUNC_MAP_UPDATE_ELEM);
    let j_exit = insns.len();
    insns.push(BpfInsn {
        code: BPF_JMP | BPF_JA,
        regs: 0,
        off: 0,
        imm: 0,
    });

    let del_pos = insns.len();
    insns[j_del].off = (del_pos - j_del - 1) as i16;
    push_ld_imm64(&mut insns, 1, BPF_PSEUDO_MAP_FD, map_fd, 0);
    push_mov64_reg(&mut insns, 2, 10);
    push_alu64_imm(&mut insns, BPF_ADD, 2, -4);
    push_call_helper(&mut insns, BPF_FUNC_MAP_DELETE_ELEM);

    let exit_pos = insns.len();
    insns[comm_err_jmp].off = (exit_pos - comm_err_jmp - 1) as i16;
    insns[j_exit].off = (exit_pos - j_exit - 1) as i16;
    push_mov64_imm(&mut insns, 0, 0);
    insns.push(BpfInsn {
        code: BPF_JMP | BPF_EXIT,
        regs: 0,
        off: 0,
        imm: 0,
    });
    insns
}

fn build_fork_tracker_insns(map_fd: libc::c_int, task_tgid_off: i32) -> Vec<BpfInsn> {
    // raw_tp/sched_process_fork(struct task_struct *parent, struct task_struct *child)
    // Stack layout:
    //   [fp - 4]  : u32 parent_tgid
    //   [fp - 8]  : u32 child_tgid
    //   [fp - 16] : u64 copied_mask
    let mut insns = Vec::new();

    // r6 = ctx[0] (parent), r7 = ctx[1] (child)
    insns.push(BpfInsn {
        code: BPF_LDX | BPF_DW | BPF_MEM,
        regs: 6 | (1 << 4),
        off: 0,
        imm: 0,
    });
    insns.push(BpfInsn {
        code: BPF_LDX | BPF_DW | BPF_MEM,
        regs: 7 | (1 << 4),
        off: 8,
        imm: 0,
    });

    // bpf_probe_read_kernel(fp - 4, 4, parent + task_tgid_off)
    push_mov64_reg(&mut insns, 1, 10);
    push_alu64_imm(&mut insns, BPF_ADD, 1, -4);
    push_mov64_imm(&mut insns, 2, 4);
    push_mov64_reg(&mut insns, 3, 6);
    push_alu64_imm(&mut insns, BPF_ADD, 3, task_tgid_off);
    push_call_helper(&mut insns, BPF_FUNC_PROBE_READ_KERNEL);
    let j_err1 = insns.len();
    insns.push(BpfInsn {
        code: BPF_JMP | BPF_JNE | BPF_K,
        regs: 0,
        off: 0,
        imm: 0,
    });

    // bpf_probe_read_kernel(fp - 8, 4, child + task_tgid_off)
    push_mov64_reg(&mut insns, 1, 10);
    push_alu64_imm(&mut insns, BPF_ADD, 1, -8);
    push_mov64_imm(&mut insns, 2, 4);
    push_mov64_reg(&mut insns, 3, 7);
    push_alu64_imm(&mut insns, BPF_ADD, 3, task_tgid_off);
    push_call_helper(&mut insns, BPF_FUNC_PROBE_READ_KERNEL);
    let j_err2 = insns.len();
    insns.push(BpfInsn {
        code: BPF_JMP | BPF_JNE | BPF_K,
        regs: 0,
        off: 0,
        imm: 0,
    });

    // Skip thread creation (`child_tgid == parent_tgid`).
    insns.push(BpfInsn {
        code: BPF_LDX | BPF_W | BPF_MEM,
        regs: 1 | (10 << 4),
        off: -4,
        imm: 0,
    });
    insns.push(BpfInsn {
        code: BPF_LDX | BPF_W | BPF_MEM,
        regs: 2 | (10 << 4),
        off: -8,
        imm: 0,
    });
    let j_same = insns.len();
    insns.push(BpfInsn {
        code: BPF_JMP | BPF_JEQ | BPF_X,
        regs: 1 | (2 << 4),
        off: 0,
        imm: 0,
    });

    // r0 = bpf_map_lookup_elem(map_fd, fp - 4)
    push_ld_imm64(&mut insns, 1, BPF_PSEUDO_MAP_FD, map_fd, 0);
    push_mov64_reg(&mut insns, 2, 10);
    push_alu64_imm(&mut insns, BPF_ADD, 2, -4);
    push_call_helper(&mut insns, BPF_FUNC_MAP_LOOKUP_ELEM);
    let j_untracked = insns.len();
    insns.push(BpfInsn {
        code: BPF_JMP | BPF_JEQ | BPF_K,
        regs: 0,
        off: 0,
        imm: 0,
    });

    // Parent tracked: copy mask to [fp - 16] and update child_tgid.
    insns.push(BpfInsn {
        code: BPF_LDX | BPF_DW | BPF_MEM,
        regs: 6,
        off: 0,
        imm: 0,
    });
    insns.push(BpfInsn {
        code: BPF_STX | BPF_DW | BPF_MEM,
        regs: 10 | (6 << 4),
        off: -16,
        imm: 0,
    });
    push_ld_imm64(&mut insns, 1, BPF_PSEUDO_MAP_FD, map_fd, 0);
    push_mov64_reg(&mut insns, 2, 10);
    push_alu64_imm(&mut insns, BPF_ADD, 2, -8);
    push_mov64_reg(&mut insns, 3, 10);
    push_alu64_imm(&mut insns, BPF_ADD, 3, -16);
    push_mov64_imm(&mut insns, 4, BPF_ANY as i32);
    push_call_helper(&mut insns, BPF_FUNC_MAP_UPDATE_ELEM);
    let j_exit = insns.len();
    insns.push(BpfInsn {
        code: BPF_JMP | BPF_JA,
        regs: 0,
        off: 0,
        imm: 0,
    });

    // Parent untracked: delete any stale entry for recycled child_tgid.
    let del_pos = insns.len();
    insns[j_untracked].off = (del_pos - j_untracked - 1) as i16;
    push_ld_imm64(&mut insns, 1, BPF_PSEUDO_MAP_FD, map_fd, 0);
    push_mov64_reg(&mut insns, 2, 10);
    push_alu64_imm(&mut insns, BPF_ADD, 2, -8);
    push_call_helper(&mut insns, BPF_FUNC_MAP_DELETE_ELEM);

    let exit_pos = insns.len();
    insns[j_err1].off = (exit_pos - j_err1 - 1) as i16;
    insns[j_err2].off = (exit_pos - j_err2 - 1) as i16;
    insns[j_same].off = (exit_pos - j_same - 1) as i16;
    insns[j_exit].off = (exit_pos - j_exit - 1) as i16;
    push_mov64_imm(&mut insns, 0, 0);
    insns.push(BpfInsn {
        code: BPF_JMP | BPF_EXIT,
        regs: 0,
        off: 0,
        imm: 0,
    });
    insns
}

/// Retires a tracked TGID entry when the last thread of a thread group exits
/// (`do_exit` decrements `tsk->signal->live` before `trace_sched_process_exit`),
/// preventing fork-only children from accumulating in the LRU hash map.
fn build_exit_tracker_insns(
    map_fd: libc::c_int,
    task_tgid_off: i32,
    task_signal_off: i32,
    signal_live_off: i32,
) -> Vec<BpfInsn> {
    // raw_tp/sched_process_exit(struct task_struct *p)
    // Stack layout:
    //   [fp - 4]  : u32 tgid
    //   [fp - 8]  : i32 signal->live.counter
    //   [fp - 16] : u64 signal ptr
    let mut insns = Vec::new();

    // r6 = ctx[0] (struct task_struct *p)
    insns.push(BpfInsn {
        code: BPF_LDX | BPF_DW | BPF_MEM,
        regs: 6 | (1 << 4),
        off: 0,
        imm: 0,
    });

    // Read p->signal into [fp - 16]
    push_mov64_reg(&mut insns, 1, 10);
    push_alu64_imm(&mut insns, BPF_ADD, 1, -16);
    push_mov64_imm(&mut insns, 2, 8);
    push_mov64_reg(&mut insns, 3, 6);
    push_alu64_imm(&mut insns, BPF_ADD, 3, task_signal_off);
    push_call_helper(&mut insns, BPF_FUNC_PROBE_READ_KERNEL);
    let j_err1 = insns.len();
    insns.push(BpfInsn {
        code: BPF_JMP | BPF_JNE | BPF_K,
        regs: 0,
        off: 0,
        imm: 0,
    });

    // r7 = *(u64 *)(fp - 16); if r7 == 0 -> exit
    insns.push(BpfInsn {
        code: BPF_LDX | BPF_DW | BPF_MEM,
        regs: 7 | (10 << 4),
        off: -16,
        imm: 0,
    });
    let j_null_sig = insns.len();
    insns.push(BpfInsn {
        code: BPF_JMP | BPF_JEQ | BPF_K,
        regs: 7,
        off: 0,
        imm: 0,
    });

    // Read signal->live.counter into [fp - 8]
    push_mov64_reg(&mut insns, 1, 10);
    push_alu64_imm(&mut insns, BPF_ADD, 1, -8);
    push_mov64_imm(&mut insns, 2, 4);
    push_mov64_reg(&mut insns, 3, 7);
    push_alu64_imm(&mut insns, BPF_ADD, 3, signal_live_off);
    push_call_helper(&mut insns, BPF_FUNC_PROBE_READ_KERNEL);
    let j_err2 = insns.len();
    insns.push(BpfInsn {
        code: BPF_JMP | BPF_JNE | BPF_K,
        regs: 0,
        off: 0,
        imm: 0,
    });

    // If (s32)live > 0, other threads in the group remain alive; keep TGID tracked.
    insns.push(BpfInsn {
        code: BPF_LDX | BPF_W | BPF_MEM,
        regs: 1 | (10 << 4),
        off: -8,
        imm: 0,
    });
    let j_still_live = insns.len();
    insns.push(BpfInsn {
        code: BPF_JMP32 | BPF_JSGT | BPF_K,
        regs: 1,
        off: 0,
        imm: 0,
    });

    // Last thread exited: read p->tgid and delete from tracked_tgids map.
    push_mov64_reg(&mut insns, 1, 10);
    push_alu64_imm(&mut insns, BPF_ADD, 1, -4);
    push_mov64_imm(&mut insns, 2, 4);
    push_mov64_reg(&mut insns, 3, 6);
    push_alu64_imm(&mut insns, BPF_ADD, 3, task_tgid_off);
    push_call_helper(&mut insns, BPF_FUNC_PROBE_READ_KERNEL);
    let j_err3 = insns.len();
    insns.push(BpfInsn {
        code: BPF_JMP | BPF_JNE | BPF_K,
        regs: 0,
        off: 0,
        imm: 0,
    });

    push_ld_imm64(&mut insns, 1, BPF_PSEUDO_MAP_FD, map_fd, 0);
    push_mov64_reg(&mut insns, 2, 10);
    push_alu64_imm(&mut insns, BPF_ADD, 2, -4);
    push_call_helper(&mut insns, BPF_FUNC_MAP_DELETE_ELEM);

    let exit_pos = insns.len();
    insns[j_err1].off = (exit_pos - j_err1 - 1) as i16;
    insns[j_null_sig].off = (exit_pos - j_null_sig - 1) as i16;
    insns[j_err2].off = (exit_pos - j_err2 - 1) as i16;
    insns[j_still_live].off = (exit_pos - j_still_live - 1) as i16;
    insns[j_err3].off = (exit_pos - j_err3 - 1) as i16;
    push_mov64_imm(&mut insns, 0, 0);
    insns.push(BpfInsn {
        code: BPF_JMP | BPF_EXIT,
        regs: 0,
        off: 0,
        imm: 0,
    });
    insns
}

fn attach_tgid_tracker(
    label: &str,
    map_fd: libc::c_int,
    procs: &[String],
    vmlinux_btf: &Btf<'_>,
    guards: &mut EbpfAttachments,
) -> Result<()> {
    let exec_insns = build_exec_tracker_insns(map_fd, procs);
    let exec_name = sanitize_prog_name("falsim_tgid_exec");
    let exec_prog = load_bpf_prog(&exec_insns, BPF_PROG_TYPE_RAW_TRACEPOINT, 0, 0, &exec_name)
        .map_err(|e| format!("ebpf object {label:?}: loading TGID exec tracker: {e}"))?;
    guards.progs.push(exec_prog);
    match attach_raw_tp_prog(exec_prog, "sched_process_exec") {
        Ok(link) => guards.links.push(link),
        Err(AttachError::NotFound) => {
            return Err(format!(
                "ebpf object {label:?}: raw_tp/sched_process_exec unavailable for track_procs"
            ));
        }
        Err(AttachError::Fatal(msg)) => {
            return Err(format!(
                "ebpf object {label:?}: attaching TGID exec tracker: {msg}"
            ));
        }
    }

    let tgid_field = vmlinux_btf
        .resolve_field_path("task_struct", "tgid")
        .map_err(|e| format!("ebpf object {label:?}: resolving task_struct.tgid: {e}"))?;
    let tgid_off = i32::try_from(tgid_field.bit_offset / 8)
        .map_err(|_| format!("ebpf object {label:?}: task_struct.tgid offset overflow"))?;
    let fork_insns = build_fork_tracker_insns(map_fd, tgid_off);
    let fork_name = sanitize_prog_name("falsim_tgid_fork");
    let fork_prog = load_bpf_prog(&fork_insns, BPF_PROG_TYPE_RAW_TRACEPOINT, 0, 0, &fork_name)
        .map_err(|e| format!("ebpf object {label:?}: loading TGID fork tracker: {e}"))?;
    guards.progs.push(fork_prog);
    match attach_raw_tp_prog(fork_prog, "sched_process_fork") {
        Ok(link) => guards.links.push(link),
        Err(AttachError::NotFound) => {
            return Err(format!(
                "ebpf object {label:?}: raw_tp/sched_process_fork unavailable for track_procs"
            ));
        }
        Err(AttachError::Fatal(msg)) => {
            return Err(format!(
                "ebpf object {label:?}: attaching TGID fork tracker: {msg}"
            ));
        }
    }

    let signal_field = vmlinux_btf
        .resolve_field_path("task_struct", "signal")
        .map_err(|e| format!("ebpf object {label:?}: resolving task_struct.signal: {e}"))?;
    let live_field = vmlinux_btf
        .resolve_field_path("signal_struct", "live")
        .map_err(|e| format!("ebpf object {label:?}: resolving signal_struct.live: {e}"))?;
    let signal_off = i32::try_from(signal_field.bit_offset / 8)
        .map_err(|_| format!("ebpf object {label:?}: task_struct.signal offset overflow"))?;
    let live_off = i32::try_from(live_field.bit_offset / 8)
        .map_err(|_| format!("ebpf object {label:?}: signal_struct.live offset overflow"))?;
    let exit_insns = build_exit_tracker_insns(map_fd, tgid_off, signal_off, live_off);
    let exit_name = sanitize_prog_name("falsim_tgid_exit");
    let exit_prog = load_bpf_prog(&exit_insns, BPF_PROG_TYPE_RAW_TRACEPOINT, 0, 0, &exit_name)
        .map_err(|e| format!("ebpf object {label:?}: loading TGID exit tracker: {e}"))?;
    guards.progs.push(exit_prog);
    match attach_raw_tp_prog(exit_prog, "sched_process_exit") {
        Ok(link) => guards.links.push(link),
        Err(AttachError::NotFound) => {
            return Err(format!(
                "ebpf object {label:?}: raw_tp/sched_process_exit unavailable for track_procs"
            ));
        }
        Err(AttachError::Fatal(msg)) => {
            return Err(format!(
                "ebpf object {label:?}: attaching TGID exit tracker: {msg}"
            ));
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// `.BTF.ext` CO-RE relocation parsing and instruction patching.
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug)]
struct CoreRelo {
    insn_off: u32,
    type_id: u32,
    access_str_off: u32,
    kind: u32,
}

struct SectionCoreRelos<'a> {
    sec_name: &'a str,
    relos: Vec<CoreRelo>,
}

fn parse_btf_ext_core_relos<'a>(
    bytes: &[u8],
    obj_btf: &'a Btf<'a>,
) -> Result<Vec<SectionCoreRelos<'a>>> {
    if bytes.len() < 24 {
        return Err("truncated .BTF.ext header".into());
    }
    let magic = read_u16(bytes, 0);
    let version = bytes[2];
    if magic != BTF_MAGIC || version != BTF_VERSION {
        return Err(format!(
            "invalid .BTF.ext header magic={magic:#x} version={version}"
        ));
    }
    let hdr_len = read_u32(bytes, 4) as usize;
    if hdr_len > bytes.len() {
        return Err(".BTF.ext hdr_len exceeds section size".into());
    }
    // CO-RE header fields sit at offsets 24..32 (`core_relo_off`, `core_relo_len`).
    if hdr_len < 32 {
        return Ok(Vec::new());
    }
    let core_off = read_u32(bytes, 24) as usize;
    let core_len = read_u32(bytes, 28) as usize;
    if core_len == 0 {
        return Ok(Vec::new());
    }
    let start = hdr_len
        .checked_add(core_off)
        .ok_or_else(|| ".BTF.ext core_relo_off overflow".to_string())?;
    let end = start
        .checked_add(core_len)
        .ok_or_else(|| ".BTF.ext core_relo_len overflow".to_string())?;
    if end > bytes.len() || core_len < 4 {
        return Err(".BTF.ext core_relo section out of bounds".into());
    }

    let rec_size = read_u32(bytes, start) as usize;
    if rec_size < 16 {
        return Err(format!(".BTF.ext invalid core_relo rec_size={rec_size}"));
    }

    let mut pos = start + 4;
    let mut sections = Vec::new();
    while pos < end {
        if pos + 8 > end {
            return Err("truncated .BTF.ext core_relo section header".into());
        }
        let sec_name_off = read_u32(bytes, pos);
        let num_info = read_u32(bytes, pos + 4) as usize;
        pos += 8;

        let recs_bytes = num_info
            .checked_mul(rec_size)
            .ok_or_else(|| ".BTF.ext core_relo records overflow".to_string())?;
        let recs_end = pos
            .checked_add(recs_bytes)
            .ok_or_else(|| ".BTF.ext core_relo records overflow".to_string())?;
        if recs_end > end {
            return Err("truncated .BTF.ext core_relo records".into());
        }

        let sec_name = obj_btf.str_at(sec_name_off);
        let mut relos = Vec::with_capacity(num_info);
        for i in 0..num_info {
            let rpos = pos + i * rec_size;
            relos.push(CoreRelo {
                insn_off: read_u32(bytes, rpos),
                type_id: read_u32(bytes, rpos + 4),
                access_str_off: read_u32(bytes, rpos + 8),
                kind: read_u32(bytes, rpos + 12),
            });
        }
        sections.push(SectionCoreRelos { sec_name, relos });
        pos = recs_end;
    }

    Ok(sections)
}

#[derive(Debug)]
enum CoreAccessStep<'a> {
    ArrayIndex(usize),
    FieldName(&'a str),
}

enum CoreWalkError {
    Missing,
    Fatal(String),
}

fn parse_access_str(raw: &str) -> Result<Vec<usize>> {
    if raw.is_empty() {
        return Err("empty CO-RE access string".into());
    }
    raw.split(':')
        .map(|part| {
            part.parse::<usize>()
                .map_err(|_| format!("invalid CO-RE access index {part:?} in {raw:?}"))
        })
        .collect()
}

/// Computes `(byte_off, read_byte_size, lshift_u64, rshift_u64)` from a single
/// aligned storage unit, matching libbpf's `bpf_core_calc_field_relo`
/// little-endian CO-RE bitfield math (re-aligning `byte_off` on each width
/// doubling and rejecting bitfields that cannot fit an aligned <= 8-byte read).
fn calc_core_field_access(tf: BtfFieldInfo) -> Result<(u32, u32, u32, u32)> {
    if tf.bitfield_size == 0 {
        if !tf.bit_offset.is_multiple_of(8) {
            return Err("unaligned non-bitfield CO-RE offset".into());
        }
        let byte_off = tf.bit_offset / 8;
        let bit_sz = tf.byte_size.saturating_mul(8);
        let shift = 64u32.saturating_sub(bit_sz);
        return Ok((byte_off, tf.byte_size, shift, shift));
    }

    let bit_sz = tf.bitfield_size;
    if bit_sz > 64 {
        return Err(format!("CO-RE bitfield size {bit_sz} exceeds 64 bits"));
    }
    let mut read_sz = tf.byte_size;
    if !matches!(read_sz, 1 | 2 | 4 | 8) {
        return Err(format!("invalid CO-RE bitfield storage width {read_sz}"));
    }

    let end_bit = tf
        .bit_offset
        .checked_add(bit_sz)
        .ok_or_else(|| "CO-RE bitfield bit range overflow".to_string())?;
    let mut byte_off = (tf.bit_offset / 8) & !(read_sz - 1);
    while end_bit - byte_off * 8 > read_sz * 8 {
        read_sz *= 2;
        if read_sz > 8 {
            return Err(format!(
                "CO-RE bitfield at bit {} (len {bit_sz}) cannot fit an aligned 8-byte read",
                tf.bit_offset
            ));
        }
        byte_off = (tf.bit_offset / 8) & !(read_sz - 1);
    }

    let rel_bit_off = tf.bit_offset - byte_off * 8;
    let lshift = 64u32
        .checked_sub(rel_bit_off + bit_sz)
        .ok_or_else(|| "CO-RE bitfield lshift underflow".to_string())?;
    let rshift = 64u32
        .checked_sub(bit_sz)
        .ok_or_else(|| "CO-RE bitfield rshift underflow".to_string())?;
    Ok((byte_off, read_sz, lshift, rshift))
}

fn bpf_size_bits(byte_size: u32) -> Option<u8> {
    match byte_size {
        1 => Some(BPF_B),
        2 => Some(BPF_H),
        4 => Some(BPF_W),
        8 => Some(BPF_DW),
        _ => None,
    }
}

fn bpf_insn_size_bytes(code: u8) -> Option<u32> {
    match code & 0x18 {
        BPF_B => Some(1),
        BPF_H => Some(2),
        BPF_W => Some(4),
        BPF_DW => Some(8),
        _ => None,
    }
}

/// Checks field type compatibility matching libbpf's `bpf_core_fields_are_compat`
/// (rejecting unrelated named enums, nonzero-offset INTs, and mismatched kinds,
/// recursively through arrays).
fn core_fields_compatible(
    local: &Btf<'_>,
    local_id: u32,
    target: &Btf<'_>,
    target_id: u32,
    depth: usize,
) -> bool {
    if depth >= 32 {
        return false;
    }
    let lid = local.resolve_modifiers(local_id);
    let tid = target.resolve_modifiers(target_id);
    let (Some(lt), Some(tt)) = (local.get_type(lid), target.get_type(tid)) else {
        return false;
    };
    let is_comp = |k: u32| matches!(k, BTF_KIND_STRUCT | BTF_KIND_UNION);
    if is_comp(lt.kind) && is_comp(tt.kind) {
        return true;
    }
    if matches!(lt.kind, BTF_KIND_ENUM | BTF_KIND_ENUM64)
        && matches!(tt.kind, BTF_KIND_ENUM | BTF_KIND_ENUM64)
    {
        let lname = essential_name(local.str_at(lt.name_off));
        let tname = essential_name(target.str_at(tt.name_off));
        return lname.is_empty() || tname.is_empty() || lname == tname;
    }
    if lt.kind != tt.kind {
        return false;
    }
    match lt.kind {
        BTF_KIND_PTR | BTF_KIND_FLOAT => true,
        BTF_KIND_INT => {
            if lt.payload_off + 4 > local.bytes.len() || tt.payload_off + 4 > target.bytes.len() {
                return false;
            }
            let l_off = (read_u32(local.bytes, lt.payload_off) >> 16) & 0xff;
            let t_off = (read_u32(target.bytes, tt.payload_off) >> 16) & 0xff;
            l_off == 0 && t_off == 0
        }
        BTF_KIND_ARRAY => {
            if lt.payload_off + 12 > local.bytes.len() || tt.payload_off + 12 > target.bytes.len() {
                return false;
            }
            let l_elem = read_u32(local.bytes, lt.payload_off);
            let t_elem = read_u32(target.bytes, tt.payload_off);
            core_fields_compatible(local, l_elem, target, t_elem, depth + 1)
        }
        _ => false,
    }
}

/// Resolves the scalar/element type metadata for a CO-RE memory access
/// (unwrapping fixed/flexible `BTF_KIND_ARRAY` to its element type when the
/// access path addresses an array field directly), propagating bitfield
/// alignment errors cleanly.
fn resolve_core_scalar_leaf(btf: &Btf<'_>, field: BtfFieldInfo) -> Result<(u32, u32, bool)> {
    if field.bitfield_size > 0 {
        let kind = btf
            .get_type(btf.resolve_modifiers(field.type_id))
            .map(|t| t.kind)
            .ok_or_else(|| format!("unknown BTF type id {} for CO-RE bitfield", field.type_id))?;
        let (_, sz, _, _) = calc_core_field_access(field)?;
        return Ok((kind, sz, field.is_signed));
    }
    let mut cur = btf.resolve_modifiers(field.type_id);
    for _ in 0..16 {
        let Some(t) = btf.get_type(cur) else {
            break;
        };
        if t.kind == BTF_KIND_ARRAY && t.payload_off + 12 <= btf.bytes.len() {
            cur = btf.resolve_modifiers(read_u32(btf.bytes, t.payload_off));
            continue;
        }
        return Ok((
            t.kind,
            btf.type_size(cur).unwrap_or(0),
            btf.is_signed_type(cur),
        ));
    }
    Ok((0, field.byte_size, field.is_signed))
}

fn apply_core_relo(
    insns: &mut [BpfInsn],
    idx: usize,
    seg_end_insn: usize,
    relo: &CoreRelo,
    obj_btf: &Btf<'_>,
    vmlinux_btf: &Btf<'_>,
) -> Result<()> {
    let access_str = obj_btf.str_at(relo.access_str_off);
    match relo.kind {
        BPF_CORE_TYPE_ID_LOCAL => {
            patch_core_imm_or_off(insns, idx, seg_end_insn, relo.type_id as u64, None)
        }
        BPF_CORE_TYPE_ID_TARGET | BPF_CORE_TYPE_EXISTS | BPF_CORE_TYPE_SIZE
        | BPF_CORE_TYPE_MATCHES => {
            let local_id = obj_btf.resolve_modifiers(relo.type_id);
            let local_ty = obj_btf
                .get_type(local_id)
                .ok_or_else(|| format!("unknown local BTF type id {}", relo.type_id))?;
            let name = essential_name(obj_btf.str_at(local_ty.name_off));
            let target_id = if name.is_empty() {
                None
            } else {
                vmlinux_btf.find_named_type_of_kind(name, local_ty.kind)
            };
            match relo.kind {
                BPF_CORE_TYPE_EXISTS => patch_core_imm_or_off(
                    insns,
                    idx,
                    seg_end_insn,
                    u64::from(target_id.is_some()),
                    None,
                ),
                BPF_CORE_TYPE_MATCHES => {
                    let matched = target_id.is_some_and(|tid| {
                        btf_types_match(obj_btf, local_id, vmlinux_btf, tid, false, 0)
                    });
                    patch_core_imm_or_off(insns, idx, seg_end_insn, u64::from(matched), None)
                }
                BPF_CORE_TYPE_ID_TARGET => {
                    if let Some(tid) = target_id {
                        patch_core_imm_or_off(insns, idx, seg_end_insn, tid as u64, None)
                    } else {
                        poison_core_insn(insns, idx, seg_end_insn)
                    }
                }
                BPF_CORE_TYPE_SIZE => {
                    if let Some(tid) = target_id
                        && let Some(sz) = vmlinux_btf.type_size(tid)
                    {
                        patch_core_imm_or_off(insns, idx, seg_end_insn, sz as u64, None)
                    } else {
                        poison_core_insn(insns, idx, seg_end_insn)
                    }
                }
                _ => unreachable!(),
            }
        }
        BPF_CORE_ENUMVAL_EXISTS | BPF_CORE_ENUMVAL_VALUE => {
            let indices = parse_access_str(access_str)?;
            let val_idx = *indices
                .first()
                .ok_or_else(|| "missing enum value index".to_string())?;
            let local_id = obj_btf.resolve_modifiers(relo.type_id);
            let (enum_name, enumerator_name) = obj_btf.enum_entry_name(local_id, val_idx)?;
            let ess_enum = essential_name(enum_name);
            let ess_val = essential_name(enumerator_name);
            let found = vmlinux_btf.find_enum_value(ess_enum, ess_val);
            match relo.kind {
                BPF_CORE_ENUMVAL_EXISTS => patch_core_imm_or_off(
                    insns,
                    idx,
                    seg_end_insn,
                    u64::from(found.is_some()),
                    None,
                ),
                BPF_CORE_ENUMVAL_VALUE => {
                    if let Some(v) = found {
                        patch_core_imm_or_off(insns, idx, seg_end_insn, v as u64, None)
                    } else {
                        poison_core_insn(insns, idx, seg_end_insn)
                    }
                }
                _ => unreachable!(),
            }
        }
        BPF_CORE_FIELD_BYTE_OFFSET
        | BPF_CORE_FIELD_BYTE_SIZE
        | BPF_CORE_FIELD_EXISTS
        | BPF_CORE_FIELD_SIGNED
        | BPF_CORE_FIELD_LSHIFT_U64
        | BPF_CORE_FIELD_RSHIFT_U64 => {
            let indices = parse_access_str(access_str)?;
            let (root_name, root_kind, base_idx, steps, local_field) =
                obj_btf.decode_core_field_spec(relo.type_id, &indices)?;
            let target_field = match vmlinux_btf
                .find_named_type_of_kind(essential_name(root_name), root_kind)
            {
                Some(tid) => match vmlinux_btf.walk_core_steps(tid, base_idx, &steps) {
                    Ok(tf)
                        if core_fields_compatible(
                            obj_btf,
                            local_field.type_id,
                            vmlinux_btf,
                            tf.type_id,
                            0,
                        ) =>
                    {
                        Some(tf)
                    }
                    Ok(_) | Err(CoreWalkError::Missing) => None,
                    Err(CoreWalkError::Fatal(msg)) => return Err(msg),
                },
                None => None,
            };

            if relo.kind == BPF_CORE_FIELD_EXISTS {
                return patch_core_imm_or_off(
                    insns,
                    idx,
                    seg_end_insn,
                    u64::from(target_field.is_some()),
                    None,
                );
            }

            let Some(tf) = target_field else {
                return poison_core_insn(insns, idx, seg_end_insn);
            };

            let (byte_off, read_sz, lshift, rshift) = calc_core_field_access(tf)?;
            match relo.kind {
                BPF_CORE_FIELD_BYTE_OFFSET => {
                    let (local_kind, local_sz, local_signed) =
                        resolve_core_scalar_leaf(obj_btf, local_field)?;
                    let (target_kind, target_sz, target_signed) =
                        resolve_core_scalar_leaf(vmlinux_btf, tf)?;
                    patch_core_imm_or_off(
                        insns,
                        idx,
                        seg_end_insn,
                        byte_off as u64,
                        Some(CoreMemResizeInfo {
                            local_kind,
                            local_sz,
                            local_signed,
                            target_kind,
                            target_sz,
                            target_signed,
                        }),
                    )
                }
                BPF_CORE_FIELD_BYTE_SIZE => {
                    patch_core_imm_or_off(insns, idx, seg_end_insn, read_sz as u64, None)
                }
                BPF_CORE_FIELD_SIGNED => {
                    patch_core_imm_or_off(insns, idx, seg_end_insn, u64::from(tf.is_signed), None)
                }
                BPF_CORE_FIELD_LSHIFT_U64 => {
                    patch_core_imm_or_off(insns, idx, seg_end_insn, lshift as u64, None)
                }
                BPF_CORE_FIELD_RSHIFT_U64 => {
                    patch_core_imm_or_off(insns, idx, seg_end_insn, rshift as u64, None)
                }
                _ => unreachable!(),
            }
        }
        other => Err(format!("unsupported CO-RE relocation kind {other}")),
    }
}

fn poison_core_insn(insns: &mut [BpfInsn], idx: usize, seg_end_insn: usize) -> Result<()> {
    let poison = BpfInsn {
        code: BPF_JMP | BPF_CALL,
        regs: 0,
        off: 0,
        imm: BPF_CORE_POISON_IMM,
    };
    if insns[idx].code == (BPF_LD | BPF_DW | BPF_IMM) {
        if idx + 1 >= seg_end_insn || idx + 1 >= insns.len() {
            return Err("CO-RE LD_IMM64 poison at end of segment".into());
        }
        insns[idx] = poison;
        insns[idx + 1] = poison;
    } else {
        insns[idx] = poison;
    }
    Ok(())
}

#[derive(Clone, Copy, Debug)]
struct CoreMemResizeInfo {
    local_kind: u32,
    local_sz: u32,
    local_signed: bool,
    target_kind: u32,
    target_sz: u32,
    target_signed: bool,
}

fn patch_core_imm_or_off(
    insns: &mut [BpfInsn],
    idx: usize,
    seg_end_insn: usize,
    value: u64,
    mem_field: Option<CoreMemResizeInfo>,
) -> Result<()> {
    let class = insns[idx].code & 0x07;
    match class {
        BPF_LDX | BPF_STX | BPF_ST => {
            let Some(info) = mem_field else {
                return Err(format!(
                    "memory instruction class {class:#x} is only valid for FIELD_BYTE_OFFSET"
                ));
            };
            let insn_sz = bpf_insn_size_bytes(insns[idx].code).ok_or_else(|| {
                format!(
                    "unsupported memory opcode {:#x} for CO-RE relocation",
                    insns[idx].code
                )
            })?;
            if info.target_sz != info.local_sz {
                let is_plain_ldx_mem = class == BPF_LDX && (insns[idx].code & 0xe0) == BPF_MEM;
                let is_unsigned_int_or_enum = |kind: u32, signed: bool| {
                    matches!(kind, BTF_KIND_INT | BTF_KIND_ENUM | BTF_KIND_ENUM64) && !signed
                };
                if is_plain_ldx_mem
                    && insn_sz == info.local_sz
                    && is_unsigned_int_or_enum(info.local_kind, info.local_signed)
                    && is_unsigned_int_or_enum(info.target_kind, info.target_signed)
                {
                    let new_size = bpf_size_bits(info.target_sz).ok_or_else(|| {
                        format!(
                            "unsupported CO-RE LDX width change {} -> {}",
                            info.local_sz, info.target_sz
                        )
                    })?;
                    insns[idx].code = (insns[idx].code & !0x18) | new_size;
                } else {
                    return Err(format!(
                        "incompatible CO-RE field width change ({} -> {}) on memory opcode {:#x} (insn width {insn_sz})",
                        info.local_sz, info.target_sz, insns[idx].code
                    ));
                }
            }
            insns[idx].off = i16::try_from(value)
                .map_err(|_| format!("CO-RE mem offset {value} exceeds i16 range"))?;
            Ok(())
        }
        BPF_ALU | BPF_ALU64 | BPF_JMP | BPF_JMP32 => {
            insns[idx].imm = i32::try_from(value as i64)
                .map_err(|_| format!("CO-RE immediate {value} exceeds i32 range"))?;
            Ok(())
        }
        BPF_LD if insns[idx].code == (BPF_LD | BPF_DW | BPF_IMM) => {
            if idx + 1 >= seg_end_insn || idx + 1 >= insns.len() {
                return Err("CO-RE LD_IMM64 at last instruction of segment".into());
            }
            insns[idx].imm = (value as u32) as i32;
            insns[idx + 1].imm = ((value >> 32) as u32) as i32;
            Ok(())
        }
        other => Err(format!(
            "unsupported instruction class {other:#x} for CO-RE relocation"
        )),
    }
}

/// Structural type matching for `BPF_CORE_TYPE_MATCHES`, mirroring libbpf's
/// `__bpf_core_types_match` (behind-pointer composite/FWD name matching, enum
/// size + enumerator name membership, and `FUNC_PROTO` signature matching).
fn btf_types_match(
    local: &Btf<'_>,
    local_id: u32,
    target: &Btf<'_>,
    target_id: u32,
    behind_ptr: bool,
    depth: usize,
) -> bool {
    if depth >= 32 {
        return false;
    }
    let lid = local.resolve_modifiers(local_id);
    let tid = target.resolve_modifiers(target_id);
    if lid == 0 && tid == 0 {
        return true;
    }
    if lid == 0 || tid == 0 {
        return false;
    }
    let (Some(lt), Some(tt)) = (local.get_type(lid), target.get_type(tid)) else {
        return false;
    };

    // Behind a pointer, `BTF_KIND_FWD` matches a same-kind `STRUCT`/`UNION`/`FWD`
    // with the same non-empty base name (stripping any `___flavor` suffix).
    if behind_ptr && (lt.kind == BTF_KIND_FWD || tt.kind == BTF_KIND_FWD) {
        let effective_kind = |t: BtfTypeEntry| match t.kind {
            BTF_KIND_FWD if t.kflag => Some(BTF_KIND_UNION),
            BTF_KIND_FWD => Some(BTF_KIND_STRUCT),
            BTF_KIND_STRUCT | BTF_KIND_UNION => Some(t.kind),
            _ => None,
        };
        let (Some(lk), Some(tk)) = (effective_kind(lt), effective_kind(tt)) else {
            return false;
        };
        let lname = essential_name(local.str_at(lt.name_off));
        let tname = essential_name(target.str_at(tt.name_off));
        return lk == tk && !lname.is_empty() && lname == tname;
    }

    let same_kind = lt.kind == tt.kind
        || (matches!(lt.kind, BTF_KIND_ENUM | BTF_KIND_ENUM64)
            && matches!(tt.kind, BTF_KIND_ENUM | BTF_KIND_ENUM64));
    if !same_kind {
        return false;
    }

    // Per libbpf `__bpf_core_types_match`, compare base type names after
    // stripping modifiers for every kind (including scalars like
    // `unsigned long` vs `unsigned long long`, composites, and enums).
    let lname = essential_name(local.str_at(lt.name_off));
    let tname = essential_name(target.str_at(tt.name_off));
    if lname != tname {
        return false;
    }

    match lt.kind {
        BTF_KIND_INT => {
            if lt.payload_off + 4 > local.bytes.len() || tt.payload_off + 4 > target.bytes.len() {
                return false;
            }
            let l_info = read_u32(local.bytes, lt.payload_off);
            let t_info = read_u32(target.bytes, tt.payload_off);
            let l_bits = l_info & 0xff;
            let t_bits = t_info & 0xff;
            let l_off = (l_info >> 16) & 0xff;
            let t_off = (t_info >> 16) & 0xff;
            lt.size_or_type == tt.size_or_type
                && l_bits == t_bits
                && l_off == 0
                && t_off == 0
                && local.is_signed_type(lid) == target.is_signed_type(tid)
        }
        BTF_KIND_FLOAT => lt.size_or_type == tt.size_or_type,
        BTF_KIND_PTR => {
            let l_sub = local.resolve_modifiers(lt.size_or_type);
            let t_sub = target.resolve_modifiers(tt.size_or_type);
            btf_types_match(local, l_sub, target, t_sub, true, depth + 1)
        }
        BTF_KIND_ARRAY => {
            if lt.payload_off + 12 > local.bytes.len() || tt.payload_off + 12 > target.bytes.len() {
                return false;
            }
            let l_elem = read_u32(local.bytes, lt.payload_off);
            let l_nelems = read_u32(local.bytes, lt.payload_off + 8);
            let t_elem = read_u32(target.bytes, tt.payload_off);
            let t_nelems = read_u32(target.bytes, tt.payload_off + 8);
            l_nelems == t_nelems
                && btf_types_match(local, l_elem, target, t_elem, behind_ptr, depth + 1)
        }
        BTF_KIND_ENUM | BTF_KIND_ENUM64 => {
            if lt.size_or_type != tt.size_or_type {
                return false;
            }
            if lt.vlen == 0 {
                return !lname.is_empty();
            }
            // Per libbpf, match enum byte size, base name, and enumerator symbol
            // membership directly on `tid` (enumerator values may shift across kernels).
            for i in 0..lt.vlen as usize {
                let Ok((_, ename)) = local.enum_entry_name(lid, i) else {
                    return false;
                };
                if !target.enum_has_enumerator(tid, essential_name(ename)) {
                    return false;
                }
            }
            true
        }
        BTF_KIND_FUNC_PROTO => {
            if lt.vlen != tt.vlen {
                return false;
            }
            if !btf_types_match(
                local,
                lt.size_or_type,
                target,
                tt.size_or_type,
                behind_ptr,
                depth + 1,
            ) {
                return false;
            }
            for i in 0..lt.vlen as usize {
                let loff = lt.payload_off + i * 8;
                let toff = tt.payload_off + i * 8;
                if loff + 8 > local.bytes.len() || toff + 8 > target.bytes.len() {
                    return false;
                }
                let l_param = read_u32(local.bytes, loff + 4);
                let t_param = read_u32(target.bytes, toff + 4);
                if !btf_types_match(local, l_param, target, t_param, behind_ptr, depth + 1) {
                    return false;
                }
            }
            true
        }
        BTF_KIND_STRUCT | BTF_KIND_UNION => {
            // Once composite kinds and base names agree behind a pointer
            // (including two anonymous composites), stop without recursing.
            if behind_ptr {
                return true;
            }
            btf_composite_members_match(local, lt, target, tt, depth)
        }
        _ => false,
    }
}

/// Direct-member structural matching for by-value composites in
/// `BPF_CORE_TYPE_MATCHES`, matching libbpf without flattening anonymous
/// composite boundaries into outer structs.
fn btf_composite_members_match(
    local: &Btf<'_>,
    lt: BtfTypeEntry,
    target: &Btf<'_>,
    tt: BtfTypeEntry,
    depth: usize,
) -> bool {
    if depth >= 32 {
        return false;
    }
    for i in 0..lt.vlen as usize {
        let moff = lt.payload_off + i * 12;
        if moff + 12 > local.bytes.len() {
            return false;
        }
        let mname = essential_name(local.str_at(read_u32(local.bytes, moff)));
        let mtype = read_u32(local.bytes, moff + 4);
        let mut matched = false;
        for j in 0..tt.vlen as usize {
            let tmoff = tt.payload_off + j * 12;
            if tmoff + 12 > target.bytes.len() {
                return false;
            }
            let tmname = essential_name(target.str_at(read_u32(target.bytes, tmoff)));
            if tmname != mname {
                continue;
            }
            let tmtype = read_u32(target.bytes, tmoff + 4);
            if btf_types_match(local, mtype, target, tmtype, false, depth + 1) {
                matched = true;
                break;
            }
        }
        if !matched {
            return false;
        }
    }
    true
}

/// Strips a CO-RE flavor suffix (`___<flavor>`) per libbpf's
/// `bpf_core_essential_name_len`, removing only the last `___` run
/// bounded on both sides by non-`_` characters.
fn essential_name(name: &str) -> &str {
    let b = name.as_bytes();
    if b.len() < 5 {
        return name;
    }
    for i in (1..=b.len() - 4).rev() {
        if b[i] == b'_'
            && b[i + 1] == b'_'
            && b[i + 2] == b'_'
            && b[i - 1] != b'_'
            && b[i + 3] != b'_'
        {
            return &name[..i];
        }
    }
    name
}

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct BpfInsn {
    code: u8,
    regs: u8,
    off: i16,
    imm: i32,
}

impl BpfInsn {
    fn src_reg(&self) -> u8 {
        (self.regs >> 4) & 0x0f
    }

    fn set_src_reg(&mut self, src: u8) {
        self.regs = (self.regs & 0x0f) | ((src & 0x0f) << 4);
    }
}

fn decode_insns(bytes: &[u8]) -> Vec<BpfInsn> {
    let mut out = Vec::with_capacity(bytes.len() / 8);
    for chunk in bytes.as_chunks::<8>().0 {
        out.push(BpfInsn {
            code: chunk[0],
            regs: chunk[1],
            off: i16::from_le_bytes([chunk[2], chunk[3]]),
            imm: i32::from_le_bytes([chunk[4], chunk[5], chunk[6], chunk[7]]),
        });
    }
    out
}

fn sanitize_prog_name(sec_name: &str) -> [u8; 16] {
    let mut name = [0u8; 16];
    for (pos, b) in sec_name.bytes().take(15).enumerate() {
        let ok = b.is_ascii_alphanumeric() || b == b'_' || b == b'.';
        name[pos] = if ok { b } else { b'_' };
    }
    name
}

// ---------------------------------------------------------------------------
// Direct `SYS_bpf` wrappers (zero libc/libbpf wrapper dependencies).
// ---------------------------------------------------------------------------

fn sys_bpf(cmd: libc::c_long, attr: &[u8]) -> std::io::Result<libc::c_int> {
    // SAFETY: `attr` is a valid aligned buffer matching Linux's `union bpf_attr`
    // layout for `cmd` and its length fits within the kernel's `bpf_attr` size.
    let rc = unsafe { libc::syscall(libc::SYS_bpf, cmd, attr.as_ptr(), attr.len() as u32) };
    if rc < 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(rc as libc::c_int)
    }
}

#[repr(C, align(8))]
struct BpfAttrBuf([u8; 160]);

impl BpfAttrBuf {
    fn new() -> Self {
        Self([0u8; 160])
    }

    fn put_u32(&mut self, off: usize, v: u32) {
        self.0[off..off + 4].copy_from_slice(&v.to_le_bytes());
    }

    fn put_u64(&mut self, off: usize, v: u64) {
        self.0[off..off + 8].copy_from_slice(&v.to_le_bytes());
    }
}

fn create_bpf_map(def: &MapDef) -> Result<libc::c_int> {
    let mut attr = BpfAttrBuf::new();
    attr.put_u32(0, def.map_type);
    attr.put_u32(4, def.key_size);
    attr.put_u32(8, def.value_size);
    attr.put_u32(12, def.max_entries);
    attr.put_u32(16, def.map_flags);
    let mname = sanitize_prog_name(&def.name);
    attr.0[28..44].copy_from_slice(&mname);

    sys_bpf(BPF_MAP_CREATE, &attr.0[..64]).map_err(|e| {
        format!(
            "BPF_MAP_CREATE(type={} key={} val={} max={} flags={:#x}): {e}",
            def.map_type, def.key_size, def.value_size, def.max_entries, def.map_flags
        )
    })
}

fn create_section_map(data: Option<&[u8]>, size: u32, is_rodata: bool) -> Result<libc::c_int> {
    let value_size = size.max(1);
    let mut attr = BpfAttrBuf::new();
    attr.put_u32(0, BPF_MAP_TYPE_ARRAY);
    attr.put_u32(4, 4); // key_size
    attr.put_u32(8, value_size);
    attr.put_u32(12, 1); // max_entries
    if is_rodata {
        attr.put_u32(16, BPF_F_RDONLY_PROG);
    }

    let fd = sys_bpf(BPF_MAP_CREATE, &attr.0[..64])
        .map_err(|e| format!("BPF_MAP_CREATE(size={value_size} ro={is_rodata}): {e}"))?;

    let mut init = vec![0u8; value_size as usize];
    if let Some(src) = data {
        let copy_len = src.len().min(init.len());
        init[..copy_len].copy_from_slice(&src[..copy_len]);
    }
    let key: u32 = 0;

    let mut upd = BpfAttrBuf::new();
    upd.put_u32(0, fd as u32);
    upd.put_u64(8, (&raw const key) as usize as u64);
    upd.put_u64(16, init.as_ptr() as usize as u64);
    upd.put_u64(24, BPF_ANY);
    if let Err(e) = sys_bpf(BPF_MAP_UPDATE_ELEM, &upd.0[..32]) {
        // SAFETY: `fd` was just created by `BPF_MAP_CREATE` and is not yet tracked.
        unsafe { libc::close(fd) };
        return Err(format!("BPF_MAP_UPDATE_ELEM: {e}"));
    }

    if is_rodata {
        let mut freeze = BpfAttrBuf::new();
        freeze.put_u32(0, fd as u32);
        if let Err(e) = sys_bpf(BPF_MAP_FREEZE, &freeze.0[..16]) {
            // SAFETY: `fd` was just created by `BPF_MAP_CREATE` and is not yet tracked.
            unsafe { libc::close(fd) };
            return Err(format!("BPF_MAP_FREEZE: {e}"));
        }
    }

    Ok(fd)
}

fn load_bpf_prog(
    insns: &[BpfInsn],
    prog_type: u32,
    expected_attach_type: u32,
    attach_btf_id: u32,
    prog_name: &[u8; 16],
) -> Result<libc::c_int> {
    let license = b"GPL\0";
    let mut log_buf = vec![0u8; 65_536];
    let insn_cnt = u32::try_from(insns.len()).map_err(|_| "BPF program too large".to_string())?;

    let mut attr = BpfAttrBuf::new();
    attr.put_u32(0, prog_type);
    attr.put_u32(4, insn_cnt);
    attr.put_u64(8, insns.as_ptr() as usize as u64);
    attr.put_u64(16, license.as_ptr() as usize as u64);
    attr.put_u32(24, 1); // log_level = 1 (basic verifier log on failure)
    attr.put_u32(28, log_buf.len() as u32);
    attr.put_u64(32, log_buf.as_mut_ptr() as usize as u64);
    attr.0[48..64].copy_from_slice(prog_name);
    attr.put_u32(68, expected_attach_type);
    attr.put_u32(108, attach_btf_id);

    match sys_bpf(BPF_PROG_LOAD, &attr.0[..128]) {
        Ok(fd) => Ok(fd),
        Err(e) => {
            let nul = log_buf
                .iter()
                .position(|&b| b == 0)
                .unwrap_or(log_buf.len());
            let log_str = String::from_utf8_lossy(&log_buf[..nul]);
            if log_str.trim().is_empty() {
                Err(format!("BPF_PROG_LOAD failed: {e}"))
            } else {
                Err(format!("BPF_PROG_LOAD failed: {e}\n{log_str}"))
            }
        }
    }
}

enum AttachError {
    NotFound,
    Fatal(String),
}

fn attach_tracing_prog(prog_fd: libc::c_int) -> std::result::Result<libc::c_int, AttachError> {
    let mut attr = BpfAttrBuf::new();
    attr.put_u64(0, 0);
    attr.put_u32(8, prog_fd as u32);
    sys_bpf(BPF_RAW_TRACEPOINT_OPEN, &attr.0[..16]).map_err(|e| {
        if e.raw_os_error() == Some(libc::ENOENT) {
            AttachError::NotFound
        } else {
            AttachError::Fatal(format!("BPF_RAW_TRACEPOINT_OPEN(tracing): {e}"))
        }
    })
}

fn attach_raw_tp_prog(
    prog_fd: libc::c_int,
    tp_name: &str,
) -> std::result::Result<libc::c_int, AttachError> {
    let cname = CString::new(tp_name)
        .map_err(|_| AttachError::Fatal(format!("raw_tp name {tp_name:?} contains NUL")))?;
    let mut attr = BpfAttrBuf::new();
    attr.put_u64(0, cname.as_ptr() as usize as u64);
    attr.put_u32(8, prog_fd as u32);
    sys_bpf(BPF_RAW_TRACEPOINT_OPEN, &attr.0[..16]).map_err(|e| {
        if e.raw_os_error() == Some(libc::ENOENT) {
            AttachError::NotFound
        } else {
            AttachError::Fatal(format!("BPF_RAW_TRACEPOINT_OPEN({tp_name:?}): {e}"))
        }
    })
}

// ---------------------------------------------------------------------------
// Userspace uprobe/uretprobe symbol resolution and perf_event PMU attachment.
// ---------------------------------------------------------------------------

/// Resolves `binary_path` completely within `root`, confining every directory
/// component, `..` traversal, and absolute or relative symlink inside `root`.
/// Returns `Ok(None)` when the path does not exist inside `root`, and errors
/// on symlink loops (`> MAX_SYMLINK_HOPS`) or I/O errors.
fn resolve_path_in_root(root: &str, binary_path: &str) -> Result<Option<PathBuf>> {
    let root_path = Path::new(root);
    let mut resolved: Vec<String> = Vec::new();
    let mut pending: Vec<String> = binary_path
        .split('/')
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect();
    pending.reverse();
    let mut hops = 0usize;

    while let Some(comp) = pending.pop() {
        if comp == "." {
            continue;
        }
        if comp == ".." {
            resolved.pop();
            continue;
        }
        let mut candidate = root_path.to_path_buf();
        for seg in &resolved {
            candidate.push(seg);
        }
        candidate.push(&comp);

        let meta = match fs::symlink_metadata(&candidate) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(format!("stat {}: {e}", candidate.display())),
        };

        if meta.file_type().is_symlink() {
            hops += 1;
            if hops > MAX_SYMLINK_HOPS {
                return Err(format!(
                    "symlink loop resolving {binary_path:?} inside {root:?}"
                ));
            }
            let target = fs::read_link(&candidate)
                .map_err(|e| format!("readlink {}: {e}", candidate.display()))?;
            let target_str = target.to_str().ok_or_else(|| {
                format!("non-UTF8 symlink target {:?} for {binary_path:?}", target)
            })?;
            if target.is_absolute() {
                resolved.clear();
            }
            let mut next_parts: Vec<String> = target_str
                .split('/')
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect();
            next_parts.reverse();
            pending.extend(next_parts);
        } else {
            resolved.push(comp);
        }
    }

    if resolved.is_empty() {
        return Ok(None);
    }
    let mut out = root_path.to_path_buf();
    for seg in &resolved {
        out.push(seg);
    }
    Ok(Some(out))
}

fn uprobe_offset_aligned(offset: u64) -> bool {
    #[cfg(target_arch = "aarch64")]
    {
        offset.is_multiple_of(4)
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        let _ = offset;
        true
    }
}

fn read_uprobe_pmu_type() -> std::result::Result<u32, AttachError> {
    let raw = fs::read_to_string(UPROBE_PMU_TYPE_PATH).map_err(|e| {
        AttachError::Fatal(format!(
            "reading {UPROBE_PMU_TYPE_PATH} failed (needs CONFIG_UPROBE_EVENTS): {e}"
        ))
    })?;
    raw.trim()
        .parse::<u32>()
        .map_err(|e| AttachError::Fatal(format!("parsing {UPROBE_PMU_TYPE_PATH} ({raw:?}): {e}")))
}

fn read_uprobe_retprobe_bit() -> std::result::Result<u32, AttachError> {
    let raw = fs::read_to_string(UPROBE_PMU_RETPROBE_FMT_PATH).map_err(|e| {
        AttachError::Fatal(format!("reading {UPROBE_PMU_RETPROBE_FMT_PATH}: {e}"))
    })?;
    let bit_str = raw
        .trim()
        .strip_prefix("config:")
        .ok_or_else(|| AttachError::Fatal(format!("unexpected retprobe format {raw:?}")))?;
    let bit = bit_str
        .parse::<u32>()
        .map_err(|e| AttachError::Fatal(format!("parsing retprobe bit {bit_str:?}: {e}")))?;
    if bit >= 64 {
        return Err(AttachError::Fatal(format!(
            "retprobe bit {bit} out of range"
        )));
    }
    Ok(bit)
}

fn attach_uprobe_prog(
    prog_fd: libc::c_int,
    binary_path: &Path,
    file_offset: u64,
    is_retprobe: bool,
) -> std::result::Result<libc::c_int, AttachError> {
    let pmu_type = read_uprobe_pmu_type()?;
    let config = if is_retprobe {
        1u64 << read_uprobe_retprobe_bit()?
    } else {
        0u64
    };
    let path_str = binary_path
        .to_str()
        .ok_or_else(|| AttachError::Fatal(format!("non-UTF8 uprobe path {binary_path:?}")))?;
    let c_path = CString::new(path_str)
        .map_err(|_| AttachError::Fatal(format!("uprobe path {path_str:?} contains NUL")))?;

    #[repr(C, align(8))]
    struct PerfEventAttrBuf([u8; 136]);

    let mut attr = PerfEventAttrBuf([0u8; 136]);
    let attr_size = attr.0.len() as u32;
    attr.0[0..4].copy_from_slice(&pmu_type.to_le_bytes());
    attr.0[4..8].copy_from_slice(&attr_size.to_le_bytes());
    attr.0[8..16].copy_from_slice(&config.to_le_bytes());
    attr.0[56..64].copy_from_slice(&(c_path.as_ptr() as usize as u64).to_le_bytes());
    attr.0[64..72].copy_from_slice(&file_offset.to_le_bytes());

    // Falsim guests are uniprocessor (`cpu = 0`, `pid = -1` attaches system-wide).
    // SAFETY: `attr` matches Linux's `struct perf_event_attr` layout and `c_path`
    // stays alive through the syscall.
    let perf_fd = unsafe {
        libc::syscall(
            libc::SYS_perf_event_open,
            attr.0.as_ptr(),
            -1 as libc::c_int,
            0 as libc::c_int,
            -1 as libc::c_int,
            PERF_FLAG_FD_CLOEXEC,
        )
    };
    if perf_fd < 0 {
        let err = std::io::Error::last_os_error();
        return Err(if err.raw_os_error() == Some(libc::ENOENT) {
            AttachError::NotFound
        } else {
            AttachError::Fatal(format!(
                "perf_event_open(uprobe {path_str}+{file_offset:#x}): {err}"
            ))
        });
    }
    let perf_fd = perf_fd as libc::c_int;

    // SAFETY: `perf_fd` is an open perf event FD and `prog_fd` is passed by value
    // as expected by `PERF_EVENT_IOC_SET_BPF`.
    let set_rc = unsafe {
        libc::syscall(
            libc::SYS_ioctl,
            perf_fd,
            PERF_EVENT_IOC_SET_BPF,
            prog_fd as libc::c_ulong,
        )
    };
    if set_rc < 0 {
        let err = std::io::Error::last_os_error();
        // SAFETY: `perf_fd` is an owned open FD.
        unsafe { libc::close(perf_fd) };
        return Err(AttachError::Fatal(format!(
            "PERF_EVENT_IOC_SET_BPF({path_str}+{file_offset:#x}): {err}"
        )));
    }

    // SAFETY: `perf_fd` is an open perf event FD with attached BPF program.
    let en_rc = unsafe {
        libc::syscall(
            libc::SYS_ioctl,
            perf_fd,
            PERF_EVENT_IOC_ENABLE,
            0 as libc::c_ulong,
        )
    };
    if en_rc < 0 {
        let err = std::io::Error::last_os_error();
        // SAFETY: `perf_fd` is an owned open FD.
        unsafe { libc::close(perf_fd) };
        return Err(AttachError::Fatal(format!(
            "PERF_EVENT_IOC_ENABLE({path_str}+{file_offset:#x}): {err}"
        )));
    }

    Ok(perf_fd)
}

fn read_bounded_range(
    file: &mut fs::File,
    file_len: u64,
    offset: u64,
    len: u64,
    what: &str,
) -> Result<Vec<u8>> {
    if len > MAX_ELF_TABLE_BYTES {
        return Err(format!(
            "{what} size {len} exceeds limit {MAX_ELF_TABLE_BYTES}"
        ));
    }
    let end = offset
        .checked_add(len)
        .ok_or_else(|| format!("{what} range {offset:#x}+{len} overflows u64"))?;
    if end > file_len {
        return Err(format!(
            "{what} range {offset:#x}..{end:#x} exceeds file size {file_len:#x}"
        ));
    }
    let len_usize = usize::try_from(len)
        .map_err(|_| format!("{what} size {len} exceeds addressable memory"))?;
    let mut buf = vec![0u8; len_usize];
    file.seek(SeekFrom::Start(offset))
        .map_err(|e| format!("seek {what} at {offset:#x}: {e}"))?;
    file.read_exact(&mut buf)
        .map_err(|e| format!("read {what} ({len} bytes at {offset:#x}): {e}"))?;
    Ok(buf)
}

#[derive(Clone, Copy)]
struct ElfSecRange {
    addr: u64,
    off: u64,
    size: u64,
}

#[derive(Clone, Copy)]
struct GoPclnHeader {
    nfunc: u64,
    text_start: u64,
    funcname_off: u64,
    cu_off: u64,
    filetab_off: u64,
    pcln_off: u64,
}

fn parse_go_pcln_header(pc: &[u8]) -> Option<GoPclnHeader> {
    if pc.len() < 72 {
        return None;
    }
    let magic = read_u32(pc, 0);
    let ptr_size = pc[7];
    if (magic != GO_PCLN_MAGIC_118 && magic != GO_PCLN_MAGIC_120) || ptr_size != 8 {
        return None;
    }
    let nfunc = read_u64(pc, 8);
    if nfunc == 0 || nfunc > GO_MAX_NFUNC {
        return None;
    }
    Some(GoPclnHeader {
        nfunc,
        text_start: read_u64(pc, 24),
        funcname_off: read_u64(pc, 32),
        cu_off: read_u64(pc, 40),
        filetab_off: read_u64(pc, 48),
        pcln_off: read_u64(pc, 64),
    })
}

fn check_go_moduledata(buf: &[u8], pcln_addr: u64, hdr: &GoPclnHeader) -> Option<u64> {
    if buf.len() < GO_MODDATA_BYTES {
        return None;
    }
    if read_u64(buf, 0) != pcln_addr {
        return None;
    }
    if read_u64(buf, 8) != pcln_addr.checked_add(hdr.funcname_off)? {
        return None;
    }
    if read_u64(buf, 32) != pcln_addr.checked_add(hdr.cu_off)? {
        return None;
    }
    if read_u64(buf, 56) != pcln_addr.checked_add(hdr.filetab_off)? {
        return None;
    }
    if read_u64(buf, 128) != pcln_addr.checked_add(hdr.pcln_off)? {
        return None;
    }
    if read_u64(buf, 136) != hdr.nfunc.checked_add(1)? {
        return None;
    }
    let minpc = read_u64(buf, 160);
    let maxpc = read_u64(buf, 168);
    (minpc != 0 && minpc < maxpc).then_some(minpc)
}

fn find_go_moduledata_rela(
    file: &mut fs::File,
    file_len: u64,
    secs: &[Option<ElfSecRange>],
    rela: ElfSecRange,
    pcln_addr: u64,
    hdr: &GoPclnHeader,
) -> Result<Option<u64>> {
    if rela.size < 24 || rela.size > (16 * 1024 * 1024) {
        return Ok(None);
    }
    let rela_bytes = read_bounded_range(file, file_len, rela.off, rela.size, ".rela.dyn")?;
    let mut cands: Vec<(u64, u64)> = Vec::new();

    for chunk in rela_bytes.as_chunks::<24>().0 {
        if cands.len() >= GO_MAX_CANDS {
            break;
        }
        let roff = read_u64(chunk, 0);
        let rinfo = read_u64(chunk, 8);
        let raddend = read_u64(chunk, 16);
        let rtype = (rinfo & 0xffff_ffff) as u32;
        if (rtype != R_X86_64_RELATIVE && rtype != R_AARCH64_RELATIVE) || raddend != pcln_addr {
            continue;
        }
        for sec in secs.iter().flatten() {
            if sec.size < GO_MODDATA_BYTES as u64 || sec.size > (8 * 1024 * 1024) {
                continue;
            }
            if let Some(rel) = roff.checked_sub(sec.addr)
                && rel <= sec.size - GO_MODDATA_BYTES as u64
            {
                if !cands.iter().any(|&(v, _)| v == roff)
                    && let Some(foff) = sec.off.checked_add(rel)
                {
                    cands.push((roff, foff));
                }
                break;
            }
        }
    }

    if cands.is_empty() {
        return Ok(None);
    }

    let mut bufs: Vec<Vec<u8>> = Vec::with_capacity(cands.len());
    for &(_, foff) in &cands {
        let buf = read_bounded_range(
            file,
            file_len,
            foff,
            GO_MODDATA_BYTES as u64,
            "go moduledata candidate",
        )?;
        bufs.push(buf);
    }

    for chunk in rela_bytes.as_chunks::<24>().0 {
        let roff = read_u64(chunk, 0);
        let rinfo = read_u64(chunk, 8);
        let raddend = read_u64(chunk, 16);
        let rtype = (rinfo & 0xffff_ffff) as u32;
        if rtype != R_X86_64_RELATIVE && rtype != R_AARCH64_RELATIVE {
            continue;
        }
        for (idx, &(base, _)) in cands.iter().enumerate() {
            if let Some(delta) = roff.checked_sub(base)
                && delta <= (GO_MODDATA_BYTES - 8) as u64
            {
                let d = delta as usize;
                bufs[idx][d..d + 8].copy_from_slice(&raddend.to_le_bytes());
            }
        }
    }

    for buf in &bufs {
        if let Some(minpc) = check_go_moduledata(buf, pcln_addr, hdr) {
            return Ok(Some(minpc));
        }
    }
    Ok(None)
}

fn find_go_moduledata_raw(
    file: &mut fs::File,
    file_len: u64,
    sec: ElfSecRange,
    pcln_addr: u64,
    hdr: &GoPclnHeader,
) -> Result<Option<u64>> {
    if sec.size < GO_MODDATA_BYTES as u64 || sec.size > (8 * 1024 * 1024) {
        return Ok(None);
    }
    let bytes = read_bounded_range(file, file_len, sec.off, sec.size, "go moduledata section")?;
    let mut off = 0usize;
    while off + GO_MODDATA_BYTES <= bytes.len() {
        if let Some(minpc) = check_go_moduledata(&bytes[off..off + GO_MODDATA_BYTES], pcln_addr, hdr)
        {
            return Ok(Some(minpc));
        }
        off += 8;
    }
    Ok(None)
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ResolvedUprobe {
    name: String,
    offset: u64,
}

fn is_uprobe_glob(symbol: &str) -> bool {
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

#[derive(Clone, Copy, PartialEq, Eq)]
enum GlobTok {
    Star,
    AnyChar,
    Literal(char),
}

fn parse_uprobe_glob(pattern: &str) -> Vec<GlobTok> {
    let chars: Vec<char> = pattern.chars().collect();
    let mut out = Vec::with_capacity(chars.len());
    for (i, &c) in chars.iter().enumerate() {
        match c {
            '?' => out.push(GlobTok::AnyChar),
            '*' => {
                let is_go_ptr = i > 0
                    && chars[i - 1] == '('
                    && chars
                        .get(i + 1)
                        .is_some_and(|&next| next.is_alphabetic() || next == '_');
                if is_go_ptr {
                    out.push(GlobTok::Literal('*'));
                } else if !matches!(out.last(), Some(GlobTok::Star)) {
                    out.push(GlobTok::Star);
                }
            }
            other => out.push(GlobTok::Literal(other)),
        }
    }
    out
}

fn uprobe_glob_match(pattern: &str, text: &str) -> bool {
    let pat = parse_uprobe_glob(pattern);
    let txt: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_pi, mut star_ti): (Option<usize>, usize) = (None, 0);

    while ti < txt.len() {
        if pi < pat.len() {
            match pat[pi] {
                GlobTok::Star => {
                    star_pi = Some(pi);
                    star_ti = ti;
                    pi += 1;
                    continue;
                }
                GlobTok::AnyChar => {
                    pi += 1;
                    ti += 1;
                    continue;
                }
                GlobTok::Literal(c) if c == txt[ti] => {
                    pi += 1;
                    ti += 1;
                    continue;
                }
                _ => {}
            }
        }
        if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pi < pat.len() && pat[pi] == GlobTok::Star {
        pi += 1;
    }
    pi == pat.len()
}

fn open_and_resolve_uprobes(
    binary_path: &Path,
    target: &str,
) -> Result<Option<(fs::File, Vec<ResolvedUprobe>)>> {
    let is_glob = is_uprobe_glob(target);
    let mut file = match fs::File::open(binary_path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if is_glob {
                return Err(format!(
                    "uprobe glob {target:?} matched 0 symbols: {binary_path:?} not found"
                ));
            }
            return Ok(None);
        }
        Err(e) => return Err(format!("opening {binary_path:?}: {e}")),
    };
    let meta = file
        .metadata()
        .map_err(|e| format!("stat {binary_path:?}: {e}"))?;
    if !meta.is_file() {
        return Err(format!("{binary_path:?} is not a regular file"));
    }
    let file_len = meta.len();

    if let Some(hex) = target
        .strip_prefix("0x")
        .or_else(|| target.strip_prefix("0X"))
    {
        let off = u64::from_str_radix(hex, 16)
            .map_err(|e| format!("invalid hex uprobe offset {target:?}: {e}"))?;
        if off >= file_len {
            return Err(format!(
                "uprobe offset {off:#x} exceeds file size {file_len:#x} of {binary_path:?}"
            ));
        }
        if !uprobe_offset_aligned(off) {
            return Err(format!(
                "uprobe offset {off:#x} is not instruction-aligned for this architecture"
            ));
        }
        return Ok(Some((
            file,
            vec![ResolvedUprobe {
                name: target.to_string(),
                offset: off,
            }],
        )));
    }

    let matches =
        resolve_elf_uprobe_matches(&mut file, file_len, binary_path, target, is_glob)?;
    if matches.is_empty() {
        if is_glob {
            return Err(format!(
                "uprobe glob {target:?} matched 0 symbols in {binary_path:?}"
            ));
        }
        return Ok(None);
    }
    Ok(Some((file, matches)))
}

#[cfg(test)]
fn open_and_resolve_uprobe_offset(
    binary_path: &Path,
    target: &str,
) -> Result<Option<(fs::File, u64)>> {
    let Some((file, matches)) = open_and_resolve_uprobes(binary_path, target)? else {
        return Ok(None);
    };
    Ok(matches.first().map(|m| (file, m.offset)))
}

fn record_glob_match(
    matches: &mut BTreeMap<u64, String>,
    total_name_bytes: &mut usize,
    foff: u64,
    sym_name: &str,
    target: &str,
    binary_path: &Path,
) -> Result<()> {
    if sym_name.len() > MAX_UPROBE_GLOB_SINGLE_NAME_BYTES {
        return Err(format!(
            "uprobe glob {target:?} matched oversized symbol ({} bytes > {MAX_UPROBE_GLOB_SINGLE_NAME_BYTES}) in {binary_path:?}",
            sym_name.len()
        ));
    }
    match matches.get_mut(&foff) {
        Some(existing) => {
            if sym_name < existing.as_str() {
                let new_total = total_name_bytes
                    .saturating_sub(existing.len())
                    .checked_add(sym_name.len())
                    .ok_or_else(|| {
                        format!(
                            "uprobe glob {target:?} retained symbol names exceed {MAX_UPROBE_GLOB_NAME_BYTES} bytes in {binary_path:?}"
                        )
                    })?;
                if new_total > MAX_UPROBE_GLOB_NAME_BYTES {
                    return Err(format!(
                        "uprobe glob {target:?} retained symbol names exceed {MAX_UPROBE_GLOB_NAME_BYTES} bytes in {binary_path:?}; narrow the pattern"
                    ));
                }
                *total_name_bytes = new_total;
                existing.clear();
                existing.push_str(sym_name);
            }
        }
        None => {
            if matches.len() >= MAX_UPROBE_GLOB_MATCHES {
                return Err(format!(
                    "uprobe glob {target:?} matched more than {MAX_UPROBE_GLOB_MATCHES} symbols in {binary_path:?}; narrow the pattern"
                ));
            }
            let new_total = total_name_bytes
                .checked_add(sym_name.len())
                .ok_or_else(|| {
                    format!(
                        "uprobe glob {target:?} retained symbol names exceed {MAX_UPROBE_GLOB_NAME_BYTES} bytes in {binary_path:?}"
                    )
                })?;
            if new_total > MAX_UPROBE_GLOB_NAME_BYTES {
                return Err(format!(
                    "uprobe glob {target:?} retained symbol names exceed {MAX_UPROBE_GLOB_NAME_BYTES} bytes in {binary_path:?}; narrow the pattern"
                ));
            }
            *total_name_bytes = new_total;
            matches.insert(foff, sym_name.to_string());
        }
    }
    Ok(())
}

fn resolve_elf_uprobe_matches(
    file: &mut fs::File,
    file_len: u64,
    binary_path: &Path,
    target: &str,
    is_glob: bool,
) -> Result<Vec<ResolvedUprobe>> {
    if file_len < 64 {
        return Err(format!("binary {binary_path:?} too small for ELF64 header"));
    }

    let ehdr = read_bounded_range(file, file_len, 0, 64, "ELF64 header")?;
    if ehdr[0..4] != ELF_MAGIC || ehdr[4] != ELFCLASS64 || ehdr[5] != ELFDATA2LSB {
        return Err(format!("{binary_path:?} is not a 64-bit little-endian ELF"));
    }
    let e_type = read_u16(&ehdr, 16);
    if e_type != ET_EXEC && e_type != ET_DYN {
        return Err(format!(
            "{binary_path:?} has unsupported ELF type {e_type} (expected ET_EXEC or ET_DYN)"
        ));
    }
    let e_phoff = read_u64(&ehdr, 32);
    let e_shoff = read_u64(&ehdr, 40);
    let e_phentsize = read_u16(&ehdr, 54) as usize;
    let e_phnum = read_u16(&ehdr, 56) as usize;
    let e_shentsize = read_u16(&ehdr, 58) as usize;
    let e_shnum = read_u16(&ehdr, 60) as usize;
    let e_shstrndx = read_u16(&ehdr, 62) as usize;

    if e_phentsize < 56 || e_phnum == 0 || e_phnum > MAX_ELF_PHDRS {
        return Err(format!(
            "{binary_path:?} has invalid ELF64 program headers (entsize={e_phentsize}, num={e_phnum})"
        ));
    }
    let ph_len = (e_phentsize as u64)
        .checked_mul(e_phnum as u64)
        .ok_or_else(|| format!("{binary_path:?} program header table size overflows"))?;
    let ph_bytes = read_bounded_range(file, file_len, e_phoff, ph_len, "program headers")?;
    let mut exec_loads: Vec<(u64, u64, u64)> = Vec::new();
    for i in 0..e_phnum {
        let base = i * e_phentsize;
        let p_type = read_u32(&ph_bytes, base);
        let p_flags = read_u32(&ph_bytes, base + 4);
        if p_type == PT_LOAD && (p_flags & PF_X) != 0 {
            let p_offset = read_u64(&ph_bytes, base + 8);
            let p_vaddr = read_u64(&ph_bytes, base + 16);
            let p_filesz = read_u64(&ph_bytes, base + 32);
            if p_filesz > 0
                && p_offset
                    .checked_add(p_filesz)
                    .is_some_and(|end| end <= file_len)
            {
                exec_loads.push((p_vaddr, p_offset, p_filesz));
            }
        }
    }

    if e_shoff == 0 || e_shentsize < 64 || e_shnum == 0 || e_shnum > MAX_ELF_SHDRS {
        return Ok(Vec::new());
    }
    if e_shstrndx >= e_shnum {
        return Err(format!(
            "{binary_path:?} has out-of-range e_shstrndx {e_shstrndx} >= {e_shnum}"
        ));
    }
    let sh_len = (e_shentsize as u64)
        .checked_mul(e_shnum as u64)
        .ok_or_else(|| format!("{binary_path:?} section header table size overflows"))?;
    let sh_bytes = read_bounded_range(file, file_len, e_shoff, sh_len, "section headers")?;
    let mut shdrs: Vec<(u32, u32, u64, u64, u64, u32, u64)> = Vec::with_capacity(e_shnum);
    for i in 0..e_shnum {
        let base = i * e_shentsize;
        shdrs.push((
            read_u32(&sh_bytes, base),      // sh_name
            read_u32(&sh_bytes, base + 4),  // sh_type
            read_u64(&sh_bytes, base + 16), // sh_addr
            read_u64(&sh_bytes, base + 24), // sh_offset
            read_u64(&sh_bytes, base + 32), // sh_size
            read_u32(&sh_bytes, base + 40), // sh_link
            read_u64(&sh_bytes, base + 56), // sh_entsize
        ));
    }

    let (_, _, _, shstr_off, shstr_size, _, _) = shdrs[e_shstrndx];
    let shstrtab = read_bounded_range(file, file_len, shstr_off, shstr_size, ".shstrtab")?;

    let mut glob_matches: BTreeMap<u64, String> = BTreeMap::new();
    let mut total_name_bytes = 0usize;

    // 1. Scan ELF `.symtab` and `.dynsym` (executable STT_FUNC symbols only).
    for &(_, sh_type, _, sh_offset, sh_size, sh_link, sh_entsize) in &shdrs {
        if (sh_type != SHT_SYMTAB && sh_type != SHT_DYNSYM) || sh_size == 0 {
            continue;
        }
        let entsize_u64 = if sh_entsize == 0 { 24 } else { sh_entsize };
        let Ok(entsize) = usize::try_from(entsize_u64) else {
            return Err(format!(
                "{binary_path:?} has invalid symbol table stride {entsize_u64}"
            ));
        };
        if entsize < 24 || entsize_u64 > sh_size || (sh_link as usize) >= shdrs.len() {
            return Err(format!(
                "{binary_path:?} has malformed symbol table header (entsize={entsize_u64}, size={sh_size}, link={sh_link})"
            ));
        }
        let (_, _, _, str_off, str_size, _, _) = shdrs[sh_link as usize];
        let sym_bytes = read_bounded_range(file, file_len, sh_offset, sh_size, "symtab")?;
        let str_bytes = read_bounded_range(file, file_len, str_off, str_size, "strtab")?;
        if is_glob {
            collect_elf_glob_symbols(
                &sym_bytes,
                entsize,
                &str_bytes,
                target,
                &exec_loads,
                file_len,
                binary_path,
                &mut glob_matches,
                &mut total_name_bytes,
            )?;
        } else if let Some(vaddr) = find_elf_symbol_vaddr(&sym_bytes, entsize, &str_bytes, target) {
            if let Some(foff) = vaddr_to_file_offset(&exec_loads, file_len, vaddr) {
                return Ok(vec![ResolvedUprobe {
                    name: target.to_string(),
                    offset: foff,
                }]);
            }
            return Ok(Vec::new());
        }
    }

    // 2. Scan Go `.gopclntab` (for stripped Go binaries such as etcd, or Go
    //    binaries with both `.symtab` and `.gopclntab`).
    let mut text_sec: Option<ElfSecRange> = None;
    let mut pcln_sec: Option<ElfSecRange> = None;
    let mut gomod_sec: Option<ElfSecRange> = None;
    let mut relro_sec: Option<ElfSecRange> = None;
    let mut noptr_sec: Option<ElfSecRange> = None;
    let mut data_sec: Option<ElfSecRange> = None;
    let mut rela_sec: Option<ElfSecRange> = None;
    let mut has_interp = false;

    for &(sh_name, sh_type, sh_addr, sh_offset, sh_size, _, _) in &shdrs {
        let name = cstr_at(&shstrtab, sh_name as usize);
        let sec = ElfSecRange {
            addr: sh_addr,
            off: sh_offset,
            size: sh_size,
        };
        match name {
            ".text" => text_sec = Some(sec),
            ".gopclntab" | ".data.rel.ro.gopclntab" if sh_size >= 72 => pcln_sec = Some(sec),
            ".go.module" => gomod_sec = Some(sec),
            ".data.rel.ro" => relro_sec = Some(sec),
            ".noptrdata" => noptr_sec = Some(sec),
            ".data" => data_sec = Some(sec),
            ".rela.dyn" if sh_type == SHT_RELA => rela_sec = Some(sec),
            ".interp" => has_interp = true,
            _ => {}
        }
    }

    if let Some(pcln) = pcln_sec {
        let pc_bytes = read_bounded_range(file, file_len, pcln.off, pcln.size, ".gopclntab")?;
        if let Some(hdr) = parse_go_pcln_header(&pc_bytes) {
            let mut text_base = hdr.text_start;
            let mod_secs = [gomod_sec, relro_sec, noptr_sec, data_sec];
            if text_base == 0
                && let Some(rela) = rela_sec
                && let Some(found) =
                    find_go_moduledata_rela(file, file_len, &mod_secs, rela, pcln.addr, &hdr)?
            {
                text_base = found;
            }
            if text_base == 0 {
                for sec in mod_secs.into_iter().flatten() {
                    if let Some(found) =
                        find_go_moduledata_raw(file, file_len, sec, pcln.addr, &hdr)?
                    {
                        text_base = found;
                        break;
                    }
                }
            }
            if text_base == 0 {
                if !has_interp
                    && let Some(text) = text_sec
                {
                    text_base = text.addr;
                } else {
                    return Err(format!(
                        "{binary_path:?}: stripped externally linked Go PIE has zero textStart and no recoverable runtime.moduledata text base"
                    ));
                }
            }

            if is_glob {
                collect_gopclntab_glob_symbols(
                    &pc_bytes,
                    text_base,
                    target,
                    &exec_loads,
                    file_len,
                    binary_path,
                    &mut glob_matches,
                    &mut total_name_bytes,
                )?;
            } else if let Some(vaddr) = find_gopclntab_symbol_vaddr(&pc_bytes, text_base, target) {
                if let Some(foff) = vaddr_to_file_offset(&exec_loads, file_len, vaddr) {
                    return Ok(vec![ResolvedUprobe {
                        name: target.to_string(),
                        offset: foff,
                    }]);
                }
                return Ok(Vec::new());
            }
        }
    }

    if !is_glob {
        return Ok(Vec::new());
    }

    let mut out: Vec<ResolvedUprobe> = glob_matches
        .into_iter()
        .map(|(offset, name)| ResolvedUprobe { name, offset })
        .collect();
    out.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.offset.cmp(&b.offset)));
    Ok(out)
}

fn vaddr_to_file_offset(
    exec_loads: &[(u64, u64, u64)],
    file_len: u64,
    vaddr: u64,
) -> Option<u64> {
    for &(p_vaddr, p_offset, p_filesz) in exec_loads {
        if let Some(rel) = vaddr.checked_sub(p_vaddr)
            && rel < p_filesz
            && let Some(foff) = p_offset.checked_add(rel)
            && foff < file_len
            && uprobe_offset_aligned(foff)
        {
            return Some(foff);
        }
    }
    None
}

fn find_elf_symbol_vaddr(
    sym_bytes: &[u8],
    entsize: usize,
    str_bytes: &[u8],
    target: &str,
) -> Option<u64> {
    if entsize < 24 {
        return None;
    }
    let mut off = 0usize;
    while let Some(end) = off.checked_add(24) {
        if end > sym_bytes.len() {
            break;
        }
        let st_name = read_u32(sym_bytes, off) as usize;
        let st_info = sym_bytes[off + 4];
        let st_shndx = read_u16(sym_bytes, off + 6);
        let st_value = read_u64(sym_bytes, off + 8);
        let sym_type = st_info & 0x0f;
        if st_shndx != 0
            && st_value != 0
            && sym_type == STT_FUNC
            && cstr_at(str_bytes, st_name) == target
        {
            return Some(st_value);
        }
        let Some(next) = off.checked_add(entsize) else {
            break;
        };
        off = next;
    }
    None
}

#[allow(
    clippy::too_many_arguments,
    reason = "ELF glob scan threads symbol/string tables, executable load ranges, and match map"
)]
fn collect_elf_glob_symbols(
    sym_bytes: &[u8],
    entsize: usize,
    str_bytes: &[u8],
    pattern: &str,
    exec_loads: &[(u64, u64, u64)],
    file_len: u64,
    binary_path: &Path,
    matches: &mut BTreeMap<u64, String>,
    total_name_bytes: &mut usize,
) -> Result<()> {
    if entsize < 24 {
        return Ok(());
    }
    let mut off = 0usize;
    while let Some(end) = off.checked_add(24) {
        if end > sym_bytes.len() {
            break;
        }
        let st_name = read_u32(sym_bytes, off) as usize;
        let st_info = sym_bytes[off + 4];
        let st_shndx = read_u16(sym_bytes, off + 6);
        let st_value = read_u64(sym_bytes, off + 8);
        let sym_type = st_info & 0x0f;
        if st_shndx != 0 && st_value != 0 && sym_type == STT_FUNC {
            let name = cstr_at(str_bytes, st_name);
            if !name.is_empty()
                && uprobe_glob_match(pattern, name)
                && let Some(foff) = vaddr_to_file_offset(exec_loads, file_len, st_value)
            {
                record_glob_match(matches, total_name_bytes, foff, name, pattern, binary_path)?;
            }
        }
        let Some(next) = off.checked_add(entsize) else {
            break;
        };
        off = next;
    }
    Ok(())
}

#[allow(
    clippy::too_many_arguments,
    reason = "gopclntab glob scan threads table bytes, text base, executable load ranges, and match map"
)]
fn collect_gopclntab_glob_symbols(
    pc: &[u8],
    text_base: u64,
    pattern: &str,
    exec_loads: &[(u64, u64, u64)],
    file_len: u64,
    binary_path: &Path,
    matches: &mut BTreeMap<u64, String>,
    total_name_bytes: &mut usize,
) -> Result<()> {
    let Some(hdr) = parse_go_pcln_header(pc) else {
        return Ok(());
    };
    if text_base == 0 {
        return Ok(());
    }
    let Ok(nfunc) = usize::try_from(hdr.nfunc) else {
        return Ok(());
    };
    let Ok(funcname_off) = usize::try_from(hdr.funcname_off) else {
        return Ok(());
    };
    let Ok(pcln_off) = usize::try_from(hdr.pcln_off) else {
        return Ok(());
    };
    if funcname_off >= pc.len() || pcln_off >= pc.len() {
        return Ok(());
    }
    let Some(ftab_bytes) = nfunc.checked_mul(8) else {
        return Ok(());
    };
    if pcln_off.checked_add(ftab_bytes).is_none_or(|e| e > pc.len()) {
        return Ok(());
    }
    for i in 0..nfunc {
        let idx = pcln_off + i * 8;
        let entry_off = read_u32(pc, idx) as u64;
        let func_off = read_u32(pc, idx + 4) as usize;
        let Some(name_field_off) = pcln_off.checked_add(func_off).and_then(|o| o.checked_add(4))
        else {
            continue;
        };
        if name_field_off
            .checked_add(4)
            .is_none_or(|e| e > pc.len())
        {
            continue;
        }
        let name_off = i32::from_le_bytes([
            pc[name_field_off],
            pc[name_field_off + 1],
            pc[name_field_off + 2],
            pc[name_field_off + 3],
        ]);
        if name_off < 0 {
            continue;
        }
        let Some(str_pos) = funcname_off.checked_add(name_off as usize) else {
            continue;
        };
        if str_pos < pc.len() {
            let name = cstr_at(pc, str_pos);
            if !name.is_empty()
                && uprobe_glob_match(pattern, name)
                && let Some(vaddr) = text_base.checked_add(entry_off)
                && let Some(foff) = vaddr_to_file_offset(exec_loads, file_len, vaddr)
            {
                record_glob_match(matches, total_name_bytes, foff, name, pattern, binary_path)?;
            }
        }
    }
    Ok(())
}

fn find_gopclntab_symbol_vaddr(pc: &[u8], text_base: u64, target: &str) -> Option<u64> {
    let hdr = parse_go_pcln_header(pc)?;
    if text_base == 0 {
        return None;
    }
    let nfunc = usize::try_from(hdr.nfunc).ok()?;
    let funcname_off = usize::try_from(hdr.funcname_off).ok()?;
    let pcln_off = usize::try_from(hdr.pcln_off).ok()?;
    if funcname_off >= pc.len() || pcln_off >= pc.len() {
        return None;
    }
    let ftab_bytes = nfunc.checked_mul(8)?;
    if pcln_off.checked_add(ftab_bytes)? > pc.len() {
        return None;
    }
    for i in 0..nfunc {
        let idx = pcln_off + i * 8;
        let entry_off = read_u32(pc, idx) as u64;
        let func_off = read_u32(pc, idx + 4) as usize;
        let name_field_off = pcln_off.checked_add(func_off)?.checked_add(4)?;
        if name_field_off.checked_add(4)? > pc.len() {
            continue;
        }
        let name_off = i32::from_le_bytes([
            pc[name_field_off],
            pc[name_field_off + 1],
            pc[name_field_off + 2],
            pc[name_field_off + 3],
        ]);
        if name_off < 0 {
            continue;
        }
        let str_pos = funcname_off.checked_add(name_off as usize)?;
        if str_pos < pc.len() && cstr_at(pc, str_pos) == target {
            return text_base.checked_add(entry_off);
        }
    }
    None
}

// ---------------------------------------------------------------------------
// Minimal ELF64 parser (zero external dependencies).
// ---------------------------------------------------------------------------

struct Elf64Shdr {
    sh_name: u32,
    sh_type: u32,
    sh_flags: u64,
    sh_offset: u64,
    sh_size: u64,
    sh_link: u32,
    sh_info: u32,
}

struct Elf64Sym {
    st_name: u32,
    st_info: u8,
    st_shndx: u16,
    st_value: u64,
    st_size: u64,
}

impl Elf64Sym {
    fn sym_type(&self) -> u8 {
        self.st_info & 0x0f
    }
}

struct Elf64Object<'a> {
    bytes: &'a [u8],
    shdrs: Vec<Elf64Shdr>,
    shstrtab: &'a [u8],
    syms: Vec<Elf64Sym>,
    strtab: &'a [u8],
}

impl<'a> Elf64Object<'a> {
    fn parse(bytes: &'a [u8]) -> Result<Self> {
        if bytes.len() < 64 {
            return Err(format!("truncated ELF64 header ({} bytes)", bytes.len()));
        }
        if bytes[0..4] != ELF_MAGIC {
            return Err("not an ELF file (bad magic)".into());
        }
        if bytes[4] != ELFCLASS64 || bytes[5] != ELFDATA2LSB {
            return Err(format!(
                "unsupported ELF class/data ({}/{}, expected 64-bit little-endian)",
                bytes[4], bytes[5]
            ));
        }
        let e_type = read_u16(bytes, 16);
        let e_machine = read_u16(bytes, 18);
        if e_type != ET_REL || e_machine != EM_BPF {
            return Err(format!(
                "expected relocatable BPF ELF64 (type={e_type} machine={e_machine})"
            ));
        }
        let e_shoff = read_u64(bytes, 40) as usize;
        let e_shentsize = read_u16(bytes, 58) as usize;
        let e_shnum = read_u16(bytes, 60) as usize;
        let e_shstrndx = read_u16(bytes, 62) as usize;
        if e_shentsize < 64 || e_shnum == 0 || e_shstrndx >= e_shnum {
            return Err("invalid ELF64 section header table metadata".into());
        }
        let sh_table_len = e_shnum
            .checked_mul(e_shentsize)
            .ok_or_else(|| "ELF64 section header table overflow".to_string())?;
        let sh_table_end = e_shoff
            .checked_add(sh_table_len)
            .ok_or_else(|| "ELF64 section header table overflow".to_string())?;
        if sh_table_end > bytes.len() {
            return Err("ELF64 section header table exceeds file length".into());
        }

        let mut shdrs = Vec::with_capacity(e_shnum);
        for i in 0..e_shnum {
            let off = e_shoff + i * e_shentsize;
            shdrs.push(Elf64Shdr {
                sh_name: read_u32(bytes, off),
                sh_type: read_u32(bytes, off + 4),
                sh_flags: read_u64(bytes, off + 8),
                sh_offset: read_u64(bytes, off + 24),
                sh_size: read_u64(bytes, off + 32),
                sh_link: read_u32(bytes, off + 40),
                sh_info: read_u32(bytes, off + 44),
            });
        }

        let shstrtab = slice_section(bytes, &shdrs[e_shstrndx])?;

        let mut syms = Vec::new();
        let mut strtab: &'a [u8] = &[];
        for sh in &shdrs {
            if sh.sh_type == SHT_SYMTAB {
                let sym_bytes = slice_section(bytes, sh)?;
                if !sym_bytes.len().is_multiple_of(24) {
                    return Err("malformed ELF64 symbol table size".into());
                }
                let str_sh = shdrs
                    .get(sh.sh_link as usize)
                    .ok_or_else(|| "ELF64 symtab sh_link out of range".to_string())?;
                strtab = slice_section(bytes, str_sh)?;
                syms.reserve(sym_bytes.len() / 24);
                for chunk in sym_bytes.as_chunks::<24>().0 {
                    syms.push(Elf64Sym {
                        st_name: read_u32(chunk, 0),
                        st_info: chunk[4],
                        st_shndx: read_u16(chunk, 6),
                        st_value: read_u64(chunk, 8),
                        st_size: read_u64(chunk, 16),
                    });
                }
                break;
            }
        }

        Ok(Self {
            bytes,
            shdrs,
            shstrtab,
            syms,
            strtab,
        })
    }

    fn shstr(&self, off: u32) -> &'a str {
        cstr_at(self.shstrtab, off as usize)
    }

    fn find_section(&self, name: &str) -> Option<(usize, &Elf64Shdr)> {
        self.shdrs
            .iter()
            .enumerate()
            .find(|(_, sh)| self.shstr(sh.sh_name) == name)
    }

    fn sym(&self, idx: usize) -> Option<&Elf64Sym> {
        self.syms.get(idx)
    }

    fn sym_name(&self, sym: &Elf64Sym) -> &'a str {
        cstr_at(self.strtab, sym.st_name as usize)
    }

    fn section_bytes(&self, sh: &Elf64Shdr) -> Result<&'a [u8]> {
        slice_section(self.bytes, sh)
    }

    fn find_func_bounds(&self, shndx: usize, byte_off: u64, sec_size: u64) -> Option<(u64, u64)> {
        self.syms.iter().find_map(|sym| {
            if sym.st_shndx as usize != shndx
                || sym.sym_type() != STT_FUNC
                || sym.st_size == 0
                || !sym.st_value.is_multiple_of(8)
                || !sym.st_size.is_multiple_of(8)
            {
                return None;
            }
            let end = sym.st_value.checked_add(sym.st_size)?;
            if end <= sec_size && byte_off >= sym.st_value && byte_off < end {
                Some((sym.st_value, end))
            } else {
                None
            }
        })
    }
}

fn slice_section<'a>(bytes: &'a [u8], sh: &Elf64Shdr) -> Result<&'a [u8]> {
    let start = usize::try_from(sh.sh_offset).map_err(|_| "ELF64 offset overflow".to_string())?;
    let size = usize::try_from(sh.sh_size).map_err(|_| "ELF64 size overflow".to_string())?;
    let end = start
        .checked_add(size)
        .ok_or_else(|| "ELF64 section range overflow".to_string())?;
    bytes
        .get(start..end)
        .ok_or_else(|| format!("ELF64 section {start}..{end} out of bounds ({})", bytes.len()))
}

// ---------------------------------------------------------------------------
// Shared BTF parser for `/sys/kernel/btf/vmlinux` and object `.BTF`.
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug)]
struct BtfFuncInfo {
    btf_id: u32,
    proto_id: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct BtfFieldInfo {
    bit_offset: u32,
    bitfield_size: u32,
    byte_size: u32,
    is_signed: bool,
    type_id: u32,
}

#[derive(Clone, Copy)]
struct BtfTypeEntry {
    name_off: u32,
    kind: u32,
    vlen: u32,
    kflag: bool,
    size_or_type: u32,
    /// Offset of the type's trailing data (after its 12-byte `btf_type` header)
    /// within the BTF byte slice.
    payload_off: usize,
}

struct Btf<'a> {
    bytes: &'a [u8],
    strings: &'a [u8],
    /// 1-indexed BTF type table (`types[id - 1]` is BTF type `id`).
    types: Vec<BtfTypeEntry>,
}

impl<'a> Btf<'a> {
    fn parse(bytes: &'a [u8]) -> Result<Self> {
        if bytes.len() < 24 {
            return Err("truncated BTF header".into());
        }
        let magic = read_u16(bytes, 0);
        let version = bytes[2];
        if magic != BTF_MAGIC || version != BTF_VERSION {
            return Err(format!(
                "invalid BTF header magic={magic:#x} version={version}"
            ));
        }
        let hdr_len = read_u32(bytes, 4) as usize;
        let type_off = read_u32(bytes, 8) as usize;
        let type_len = read_u32(bytes, 12) as usize;
        let str_off = read_u32(bytes, 16) as usize;
        let str_len = read_u32(bytes, 20) as usize;

        let type_start = hdr_len
            .checked_add(type_off)
            .ok_or_else(|| "BTF type_off overflow".to_string())?;
        let type_end = type_start
            .checked_add(type_len)
            .ok_or_else(|| "BTF type_len overflow".to_string())?;
        let str_start = hdr_len
            .checked_add(str_off)
            .ok_or_else(|| "BTF str_off overflow".to_string())?;
        let str_end = str_start
            .checked_add(str_len)
            .ok_or_else(|| "BTF str_len overflow".to_string())?;
        if type_end > bytes.len() || str_end > bytes.len() {
            return Err("BTF sections exceed file size".into());
        }

        let strings = &bytes[str_start..str_end];
        let mut types = Vec::new();
        let mut pos = type_start;
        while pos + 12 <= type_end {
            let name_off = read_u32(bytes, pos);
            let info = read_u32(bytes, pos + 4);
            let size_or_type = read_u32(bytes, pos + 8);
            let kind = (info >> 24) & 0x1f;
            let vlen = info & 0xffff;
            let kflag = (info >> 31) != 0;
            let payload_off = pos + 12;
            let extra = btf_type_extra_size(kind, vlen);
            let next = payload_off
                .checked_add(extra)
                .ok_or_else(|| "BTF type payload overflow".to_string())?;
            if next > type_end {
                return Err("truncated BTF type payload".into());
            }
            types.push(BtfTypeEntry {
                name_off,
                kind,
                vlen,
                kflag,
                size_or_type,
                payload_off,
            });
            pos = next;
        }
        if pos != type_end {
            return Err("trailing bytes in BTF type section".into());
        }

        Ok(Self {
            bytes,
            strings,
            types,
        })
    }

    fn str_at(&self, off: u32) -> &'a str {
        cstr_at(self.strings, off as usize)
    }

    fn get_type(&self, id: u32) -> Option<BtfTypeEntry> {
        if id == 0 {
            return None;
        }
        self.types.get((id - 1) as usize).copied()
    }

    fn find_func(&self, name: &str) -> Option<BtfFuncInfo> {
        for (idx, t) in self.types.iter().enumerate() {
            if t.kind == BTF_KIND_FUNC && self.str_at(t.name_off) == name {
                return Some(BtfFuncInfo {
                    btf_id: (idx + 1) as u32,
                    proto_id: t.size_or_type,
                });
            }
        }
        None
    }

    fn find_named_type(&self, name: &str) -> Option<u32> {
        for (idx, t) in self.types.iter().enumerate() {
            if matches!(
                t.kind,
                BTF_KIND_STRUCT | BTF_KIND_UNION | BTF_KIND_TYPEDEF | BTF_KIND_ENUM | BTF_KIND_ENUM64
            ) && self.str_at(t.name_off) == name
            {
                return Some((idx + 1) as u32);
            }
        }
        None
    }

    fn find_named_type_of_kind(&self, name: &str, kind: u32) -> Option<u32> {
        for (idx, t) in self.types.iter().enumerate() {
            let kind_match = t.kind == kind
                || (matches!(kind, BTF_KIND_ENUM | BTF_KIND_ENUM64)
                    && matches!(t.kind, BTF_KIND_ENUM | BTF_KIND_ENUM64));
            if kind_match && self.str_at(t.name_off) == name {
                return Some((idx + 1) as u32);
            }
        }
        None
    }

    /// Resolves BTF type modifiers (`typedef`, `const`, `volatile`, `restrict`,
    /// `type_tag`) to the underlying concrete type ID (or `0` for `void`).
    fn resolve_modifiers(&self, mut id: u32) -> u32 {
        for _ in 0..32 {
            let Some(t) = self.get_type(id) else {
                return 0;
            };
            match t.kind {
                BTF_KIND_TYPEDEF
                | BTF_KIND_VOLATILE
                | BTF_KIND_CONST
                | BTF_KIND_RESTRICT
                | BTF_KIND_TYPE_TAG => {
                    id = t.size_or_type;
                }
                _ => return id,
            }
        }
        id
    }

    fn ptr_target(&self, id: u32) -> Option<u32> {
        let resolved = self.resolve_modifiers(id);
        let t = self.get_type(resolved)?;
        (t.kind == BTF_KIND_PTR).then_some(t.size_or_type)
    }

    /// Decodes a libbpf BTF-defined map `__uint(field, N)` encoded as
    /// `int (*field)[N]` (`BTF_KIND_PTR -> BTF_KIND_ARRAY -> nelems`).
    fn decode_btf_uint_field(&self, id: u32) -> Option<u32> {
        let ptr_target = self.ptr_target(id)?;
        let arr_id = self.resolve_modifiers(ptr_target);
        let arr = self.get_type(arr_id)?;
        if arr.kind != BTF_KIND_ARRAY || arr.payload_off + 12 > self.bytes.len() {
            return None;
        }
        Some(read_u32(self.bytes, arr.payload_off + 8))
    }

    /// Computes the byte size of a BTF type (64-bit little-endian BPF/Linux ABI).
    fn type_size(&self, id: u32) -> Option<u32> {
        self.type_size_depth(id, 0)
    }

    fn type_size_depth(&self, id: u32, depth: usize) -> Option<u32> {
        if depth > 32 {
            return None;
        }
        let resolved = self.resolve_modifiers(id);
        let t = self.get_type(resolved)?;
        match t.kind {
            BTF_KIND_INT
            | BTF_KIND_STRUCT
            | BTF_KIND_UNION
            | BTF_KIND_ENUM
            | BTF_KIND_ENUM64
            | BTF_KIND_FLOAT => Some(t.size_or_type),
            BTF_KIND_PTR => Some(8),
            BTF_KIND_ARRAY => {
                if t.payload_off + 12 > self.bytes.len() {
                    return None;
                }
                let elem_id = read_u32(self.bytes, t.payload_off);
                let nelems = read_u32(self.bytes, t.payload_off + 8);
                let elem_sz = self.type_size_depth(elem_id, depth + 1)?;
                elem_sz.checked_mul(nelems)
            }
            _ => None,
        }
    }

    fn is_signed_type(&self, id: u32) -> bool {
        let resolved = self.resolve_modifiers(id);
        let Some(t) = self.get_type(resolved) else {
            return false;
        };
        match t.kind {
            BTF_KIND_INT if t.payload_off + 4 <= self.bytes.len() => {
                let data = read_u32(self.bytes, t.payload_off);
                ((data >> 24) & 0x0f) & 1 != 0
            }
            BTF_KIND_ENUM | BTF_KIND_ENUM64 => t.kflag,
            _ => false,
        }
    }

    /// Resolves a dotted field path (e.g. `"f_path.dentry"`) on a named struct/union,
    /// descending through anonymous nested structs/unions automatically.
    fn resolve_field_path(&self, type_name: &str, field_path: &str) -> Result<BtfFieldInfo> {
        let root_id = self
            .find_named_type(type_name)
            .ok_or_else(|| format!("kernel BTF type {type_name:?} not found"))?;
        let mut cur_id = self.resolve_modifiers(root_id);
        let mut total_bit_off: u32 = 0;
        let mut last_bitfield_size: u32 = 0;

        for seg in field_path.split('.') {
            if seg.is_empty() {
                return Err(format!("empty field segment in {type_name}.{field_path}"));
            }
            let (member_type, rel_bit_off, bitfield_sz) =
                self.find_member_recursive(cur_id, seg, 0).ok_or_else(|| {
                    format!("field {seg:?} not found in {type_name}.{field_path}")
                })?;
            total_bit_off = total_bit_off
                .checked_add(rel_bit_off)
                .ok_or_else(|| format!("bit offset overflow in {type_name}.{field_path}"))?;
            last_bitfield_size = bitfield_sz;
            cur_id = self.resolve_modifiers(member_type);
        }

        let byte_size = self.type_size(cur_id).unwrap_or(0);
        let is_signed = self.is_signed_type(cur_id);
        Ok(BtfFieldInfo {
            bit_offset: total_bit_off,
            bitfield_size: last_bitfield_size,
            byte_size,
            is_signed,
            type_id: cur_id,
        })
    }

    fn find_member_recursive(
        &self,
        struct_id: u32,
        name: &str,
        depth: usize,
    ) -> Option<(u32, u32, u32)> {
        if depth > 16 {
            return None;
        }
        let resolved = self.resolve_modifiers(struct_id);
        let st = self.get_type(resolved)?;
        if st.kind != BTF_KIND_STRUCT && st.kind != BTF_KIND_UNION {
            return None;
        }
        for i in 0..st.vlen as usize {
            let moff = st.payload_off + i * 12;
            if moff + 12 > self.bytes.len() {
                return None;
            }
            let mname = self.str_at(read_u32(self.bytes, moff));
            let mtype = read_u32(self.bytes, moff + 4);
            let raw_off = read_u32(self.bytes, moff + 8);
            let (bit_off, bf_sz) = if st.kflag {
                (raw_off & 0x00ff_ffff, raw_off >> 24)
            } else {
                (raw_off, 0)
            };

            if mname == name {
                return Some((mtype, bit_off, bf_sz));
            }
            if mname.is_empty()
                && let Some((sub_ty, sub_bit, sub_bf)) =
                    self.find_member_recursive(mtype, name, depth + 1)
            {
                return Some((sub_ty, bit_off.checked_add(sub_bit)?, sub_bf));
            }
        }
        None
    }

    /// Decodes a local `.BTF` CO-RE access path (`"0:2:1"`) into root type info,
    /// named field / array steps, and local field metadata.
    fn decode_core_field_spec(
        &self,
        root_type_id: u32,
        indices: &[usize],
    ) -> Result<(&'a str, u32, usize, Vec<CoreAccessStep<'a>>, BtfFieldInfo)> {
        let base_idx = *indices
            .first()
            .ok_or_else(|| "CO-RE access path is empty".to_string())?;
        let root_id = self.resolve_modifiers(root_type_id);
        let root_ty = self
            .get_type(root_id)
            .ok_or_else(|| format!("unknown local BTF root type {root_type_id}"))?;
        let root_name = self.str_at(root_ty.name_off);
        let root_sz = self
            .type_size(root_id)
            .ok_or_else(|| format!("local BTF root type {root_type_id} has unknown size"))?;

        let base_u32 = u32::try_from(base_idx)
            .map_err(|_| format!("CO-RE base index {base_idx} overflow"))?;
        let mut local_bit_off = base_u32
            .checked_mul(root_sz)
            .and_then(|b| b.checked_mul(8))
            .ok_or_else(|| "local CO-RE base index offset overflow".to_string())?;
        let mut local_bf_sz = 0u32;

        let mut cur_id = root_id;
        let mut steps = Vec::new();
        for &idx in &indices[1..] {
            cur_id = self.resolve_modifiers(cur_id);
            let cur = self
                .get_type(cur_id)
                .ok_or_else(|| format!("dangling local BTF type {cur_id}"))?;
            match cur.kind {
                BTF_KIND_ARRAY => {
                    if cur.payload_off + 12 > self.bytes.len() {
                        return Err("truncated BTF_KIND_ARRAY".into());
                    }
                    let elem_id = read_u32(self.bytes, cur.payload_off);
                    let nelems = read_u32(self.bytes, cur.payload_off + 8);
                    // Honor flexible arrays (`nelems == 0`), reject out-of-bounds fixed indices.
                    if nelems > 0 && idx >= nelems as usize {
                        return Err(format!(
                            "local CO-RE array index {idx} out of bounds (nelems={nelems})"
                        ));
                    }
                    let elem_sz = self
                        .type_size(elem_id)
                        .ok_or_else(|| "local array element has unknown size".to_string())?;
                    let idx_u32 = u32::try_from(idx)
                        .map_err(|_| format!("local CO-RE array index {idx} overflow"))?;
                    let delta = idx_u32
                        .checked_mul(elem_sz)
                        .and_then(|b| b.checked_mul(8))
                        .ok_or_else(|| "local CO-RE array offset overflow".to_string())?;
                    local_bit_off = local_bit_off
                        .checked_add(delta)
                        .ok_or_else(|| "local CO-RE bit offset overflow".to_string())?;
                    local_bf_sz = 0;
                    steps.push(CoreAccessStep::ArrayIndex(idx));
                    cur_id = elem_id;
                }
                BTF_KIND_STRUCT | BTF_KIND_UNION => {
                    if idx >= cur.vlen as usize {
                        return Err(format!(
                            "CO-RE member index {idx} out of range (vlen={})",
                            cur.vlen
                        ));
                    }
                    let moff = cur.payload_off + idx * 12;
                    if moff + 12 > self.bytes.len() {
                        return Err("truncated BTF_KIND_STRUCT member".into());
                    }
                    let mname = self.str_at(read_u32(self.bytes, moff));
                    let mtype = read_u32(self.bytes, moff + 4);
                    let raw_off = read_u32(self.bytes, moff + 8);
                    let (rel_bit, bf_sz) = if cur.kflag {
                        (raw_off & 0x00ff_ffff, raw_off >> 24)
                    } else {
                        (raw_off, 0)
                    };
                    local_bit_off = local_bit_off
                        .checked_add(rel_bit)
                        .ok_or_else(|| "local CO-RE bit offset overflow".to_string())?;
                    local_bf_sz = bf_sz;
                    if !mname.is_empty() {
                        steps.push(CoreAccessStep::FieldName(mname));
                    }
                    cur_id = mtype;
                }
                other => {
                    return Err(format!(
                        "unexpected BTF kind {other} while walking CO-RE access path"
                    ));
                }
            }
        }
        let resolved_leaf = self.resolve_modifiers(cur_id);
        let local_field = BtfFieldInfo {
            bit_offset: local_bit_off,
            bitfield_size: local_bf_sz,
            byte_size: self.type_size(resolved_leaf).unwrap_or(0),
            is_signed: self.is_signed_type(resolved_leaf),
            type_id: resolved_leaf,
        };
        Ok((root_name, root_ty.kind, base_idx, steps, local_field))
    }

    fn walk_core_steps(
        &self,
        target_root_id: u32,
        base_idx: usize,
        steps: &[CoreAccessStep<'_>],
    ) -> std::result::Result<BtfFieldInfo, CoreWalkError> {
        let mut cur_id = self.resolve_modifiers(target_root_id);
        let root_sz = self
            .type_size(cur_id)
            .ok_or_else(|| CoreWalkError::Fatal("CO-RE root type has unknown size".into()))?;
        let base_u32 = u32::try_from(base_idx)
            .map_err(|_| CoreWalkError::Fatal(format!("CO-RE base index {base_idx} overflow")))?;
        let mut total_bit_off = base_u32
            .checked_mul(root_sz)
            .and_then(|b| b.checked_mul(8))
            .ok_or_else(|| CoreWalkError::Fatal("CO-RE base index offset overflow".into()))?;
        let mut last_bf_sz = 0u32;

        for step in steps {
            match *step {
                CoreAccessStep::ArrayIndex(i) => {
                    cur_id = self.resolve_modifiers(cur_id);
                    let arr = self
                        .get_type(cur_id)
                        .filter(|t| t.kind == BTF_KIND_ARRAY)
                        .ok_or(CoreWalkError::Missing)?;
                    if arr.payload_off + 12 > self.bytes.len() {
                        return Err(CoreWalkError::Fatal("truncated target BTF_KIND_ARRAY".into()));
                    }
                    let elem_id = read_u32(self.bytes, arr.payload_off);
                    let nelems = read_u32(self.bytes, arr.payload_off + 8);
                    // Honor flexible arrays (`nelems == 0`); treat out-of-bounds fixed arrays as missing.
                    if nelems > 0 && i >= nelems as usize {
                        return Err(CoreWalkError::Missing);
                    }
                    let elem_sz = self.type_size(elem_id).ok_or_else(|| {
                        CoreWalkError::Fatal("target array element has unknown size".into())
                    })?;
                    let idx_u32 = u32::try_from(i).map_err(|_| {
                        CoreWalkError::Fatal(format!("target CO-RE array index {i} overflow"))
                    })?;
                    let delta = idx_u32
                        .checked_mul(elem_sz)
                        .and_then(|b| b.checked_mul(8))
                        .ok_or_else(|| {
                            CoreWalkError::Fatal("target array index offset overflow".into())
                        })?;
                    total_bit_off = total_bit_off
                        .checked_add(delta)
                        .ok_or_else(|| CoreWalkError::Fatal("CO-RE bit offset overflow".into()))?;
                    last_bf_sz = 0;
                    cur_id = elem_id;
                }
                CoreAccessStep::FieldName(name) => {
                    let (mtype, rel_bit, bf_sz) = self
                        .find_member_recursive(cur_id, name, 0)
                        .ok_or(CoreWalkError::Missing)?;
                    total_bit_off = total_bit_off
                        .checked_add(rel_bit)
                        .ok_or_else(|| CoreWalkError::Fatal("CO-RE bit offset overflow".into()))?;
                    last_bf_sz = bf_sz;
                    cur_id = mtype;
                }
            }
        }

        let resolved = self.resolve_modifiers(cur_id);
        Ok(BtfFieldInfo {
            bit_offset: total_bit_off,
            bitfield_size: last_bf_sz,
            byte_size: self.type_size(resolved).unwrap_or(0),
            is_signed: self.is_signed_type(resolved),
            type_id: resolved,
        })
    }

    fn enum_entry_name(&self, enum_id: u32, idx: usize) -> Result<(&'a str, &'a str)> {
        let t = self
            .get_type(enum_id)
            .ok_or_else(|| format!("unknown local BTF enum id {enum_id}"))?;
        let stride = match t.kind {
            BTF_KIND_ENUM => 8,
            BTF_KIND_ENUM64 => 12,
            other => return Err(format!("expected BTF enum type, got kind {other}")),
        };
        if idx >= t.vlen as usize {
            return Err(format!("enum index {idx} out of range (vlen={})", t.vlen));
        }
        let off = t.payload_off + idx * stride;
        if off + stride > self.bytes.len() {
            return Err("truncated BTF enum entries".into());
        }
        Ok((self.str_at(t.name_off), self.str_at(read_u32(self.bytes, off))))
    }

    fn enum_has_enumerator(&self, enum_id: u32, enumerator_name: &str) -> bool {
        let Some(t) = self.get_type(enum_id) else {
            return false;
        };
        let stride = match t.kind {
            BTF_KIND_ENUM => 8,
            BTF_KIND_ENUM64 => 12,
            _ => return false,
        };
        for i in 0..t.vlen as usize {
            let off = t.payload_off + i * stride;
            if off + stride > self.bytes.len() {
                return false;
            }
            if essential_name(self.str_at(read_u32(self.bytes, off))) == enumerator_name {
                return true;
            }
        }
        false
    }

    fn find_enum_value(&self, enum_name: &str, enumerator_name: &str) -> Option<i64> {
        let tid = self.find_named_type_of_kind(enum_name, BTF_KIND_ENUM)?;
        let t = self.get_type(tid)?;
        match t.kind {
            BTF_KIND_ENUM => {
                for i in 0..t.vlen as usize {
                    let off = t.payload_off + i * 8;
                    if off + 8 > self.bytes.len() {
                        return None;
                    }
                    if self.str_at(read_u32(self.bytes, off)) == enumerator_name {
                        let raw = read_u32(self.bytes, off + 4);
                        return Some(if t.kflag {
                            (raw as i32) as i64
                        } else {
                            raw as i64
                        });
                    }
                }
                None
            }
            BTF_KIND_ENUM64 => {
                for i in 0..t.vlen as usize {
                    let off = t.payload_off + i * 12;
                    if off + 12 > self.bytes.len() {
                        return None;
                    }
                    if self.str_at(read_u32(self.bytes, off)) == enumerator_name {
                        let lo = read_u32(self.bytes, off + 4) as u64;
                        let hi = read_u32(self.bytes, off + 8) as u64;
                        return Some(((hi << 32) | lo) as i64);
                    }
                }
                None
            }
            _ => None,
        }
    }

    /// Computes the byte offset of the `fexit` return value inside `u64 *ctx`
    /// (`ctx[nargs_slots]`) from `BTF_KIND_FUNC_PROTO`.
    fn fexit_retval_offset(&self, func: BtfFuncInfo) -> Result<i16> {
        let proto = self
            .get_type(func.proto_id)
            .filter(|t| t.kind == BTF_KIND_FUNC_PROTO)
            .ok_or_else(|| format!("missing BTF_KIND_FUNC_PROTO for id {}", func.btf_id))?;

        if self.resolve_modifiers(proto.size_or_type) == 0 {
            return Err("fexit function has void return type; cannot read retval()".into());
        }

        let mut arg_slots: usize = 0;
        for i in 0..proto.vlen as usize {
            let param_off = proto.payload_off + i * 8;
            if param_off + 8 > self.bytes.len() {
                return Err("truncated BTF_KIND_FUNC_PROTO params".into());
            }
            let param_type_id = read_u32(self.bytes, param_off + 4);
            // Varargs sentinel (`type == 0`).
            if param_type_id == 0 {
                break;
            }
            let resolved = self.resolve_modifiers(param_type_id);
            let slots = match self.get_type(resolved) {
                Some(t)
                    if (t.kind == BTF_KIND_STRUCT || t.kind == BTF_KIND_UNION)
                        && t.size_or_type > 8 =>
                {
                    (t.size_or_type as usize).div_ceil(8)
                }
                _ => 1,
            };
            arg_slots += slots;
        }

        let byte_off = arg_slots
            .checked_mul(8)
            .and_then(|v| i16::try_from(v).ok())
            .ok_or_else(|| "fexit retval ctx offset overflow".to_string())?;
        Ok(byte_off)
    }
}

fn btf_type_extra_size(kind: u32, vlen: u32) -> usize {
    let vlen = vlen as usize;
    match kind {
        BTF_KIND_INT => 4,
        BTF_KIND_ARRAY => 12,
        BTF_KIND_STRUCT | BTF_KIND_UNION => vlen * 12,
        BTF_KIND_ENUM => vlen * 8,
        BTF_KIND_FUNC_PROTO => vlen * 8,
        BTF_KIND_VAR => 4,
        BTF_KIND_DATASEC => vlen * 12,
        BTF_KIND_DECL_TAG => 4,
        BTF_KIND_ENUM64 => vlen * 12,
        BTF_KIND_PTR | BTF_KIND_FWD | BTF_KIND_TYPEDEF | BTF_KIND_VOLATILE | BTF_KIND_CONST
        | BTF_KIND_RESTRICT | BTF_KIND_FUNC | BTF_KIND_FLOAT | BTF_KIND_TYPE_TAG => 0,
        _ => 0,
    }
}

fn cstr_at(table: &[u8], off: usize) -> &str {
    let Some(rest) = table.get(off..) else {
        return "";
    };
    let end = rest.iter().position(|&b| b == 0).unwrap_or(rest.len());
    std::str::from_utf8(&rest[..end]).unwrap_or("")
}

fn read_u16(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([b[off], b[off + 1]])
}

fn read_u32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

fn read_u64(b: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        b[off],
        b[off + 1],
        b[off + 2],
        b[off + 3],
        b[off + 4],
        b[off + 5],
        b[off + 6],
        b[off + 7],
    ])
}

#[cfg(test)]
mod tests {
    use super::*;

    struct SyntheticBtfBuilder {
        strings: Vec<u8>,
        types: Vec<u8>,
        next_id: u32,
    }

    impl SyntheticBtfBuilder {
        fn new() -> Self {
            Self {
                strings: vec![0],
                types: Vec::new(),
                next_id: 1,
            }
        }

        fn add_str(&mut self, s: &str) -> u32 {
            if s.is_empty() {
                return 0;
            }
            let off = self.strings.len() as u32;
            self.strings.extend_from_slice(s.as_bytes());
            self.strings.push(0);
            off
        }

        fn push_hdr(&mut self, name: &str, kind: u32, vlen: u32, kflag: bool, st: u32) -> u32 {
            let name_off = self.add_str(name);
            let info = (u32::from(kflag) << 31) | (kind << 24) | (vlen & 0xffff);
            self.types.extend_from_slice(&name_off.to_le_bytes());
            self.types.extend_from_slice(&info.to_le_bytes());
            self.types.extend_from_slice(&st.to_le_bytes());
            let id = self.next_id;
            self.next_id += 1;
            id
        }

        fn add_int(&mut self, name: &str, size: u32, signed: bool) -> u32 {
            let id = self.push_hdr(name, BTF_KIND_INT, 0, false, size);
            let enc = (u32::from(signed) << 24) | (size * 8);
            self.types.extend_from_slice(&enc.to_le_bytes());
            id
        }

        fn add_ptr(&mut self, target: u32) -> u32 {
            self.push_hdr("", BTF_KIND_PTR, 0, false, target)
        }

        fn add_array(&mut self, elem: u32, index: u32, nelems: u32) -> u32 {
            let id = self.push_hdr("", BTF_KIND_ARRAY, 0, false, 0);
            self.types.extend_from_slice(&elem.to_le_bytes());
            self.types.extend_from_slice(&index.to_le_bytes());
            self.types.extend_from_slice(&nelems.to_le_bytes());
            id
        }

        fn add_struct(
            &mut self,
            name: &str,
            size: u32,
            members: &[(&str, u32, u32)],
        ) -> u32 {
            let id = self.push_hdr(name, BTF_KIND_STRUCT, members.len() as u32, false, size);
            for &(mname, mtype, bit_off) in members {
                let noff = self.add_str(mname);
                self.types.extend_from_slice(&noff.to_le_bytes());
                self.types.extend_from_slice(&mtype.to_le_bytes());
                self.types.extend_from_slice(&bit_off.to_le_bytes());
            }
            id
        }

        fn add_bitfield_struct(
            &mut self,
            name: &str,
            size: u32,
            members: &[(&str, u32, u32, u32)],
        ) -> u32 {
            let id = self.push_hdr(name, BTF_KIND_STRUCT, members.len() as u32, true, size);
            for &(mname, mtype, bit_off, bf_sz) in members {
                let noff = self.add_str(mname);
                let packed = (bf_sz << 24) | (bit_off & 0x00ff_ffff);
                self.types.extend_from_slice(&noff.to_le_bytes());
                self.types.extend_from_slice(&mtype.to_le_bytes());
                self.types.extend_from_slice(&packed.to_le_bytes());
            }
            id
        }

        fn add_union(
            &mut self,
            name: &str,
            size: u32,
            members: &[(&str, u32, u32)],
        ) -> u32 {
            let id = self.push_hdr(name, BTF_KIND_UNION, members.len() as u32, false, size);
            for &(mname, mtype, bit_off) in members {
                let noff = self.add_str(mname);
                self.types.extend_from_slice(&noff.to_le_bytes());
                self.types.extend_from_slice(&mtype.to_le_bytes());
                self.types.extend_from_slice(&bit_off.to_le_bytes());
            }
            id
        }

        fn add_var(&mut self, name: &str, ty: u32) -> u32 {
            let id = self.push_hdr(name, BTF_KIND_VAR, 0, false, ty);
            self.types.extend_from_slice(&1u32.to_le_bytes()); // global linkage
            id
        }

        fn add_datasec(&mut self, name: &str, vars: &[(u32, u32, u32)]) -> u32 {
            let id = self.push_hdr(name, BTF_KIND_DATASEC, vars.len() as u32, false, 0);
            for &(tid, off, sz) in vars {
                self.types.extend_from_slice(&tid.to_le_bytes());
                self.types.extend_from_slice(&off.to_le_bytes());
                self.types.extend_from_slice(&sz.to_le_bytes());
            }
            id
        }

        fn add_enum(&mut self, name: &str, entries: &[(&str, i32)]) -> u32 {
            let id = self.push_hdr(name, BTF_KIND_ENUM, entries.len() as u32, true, 4);
            for &(ename, val) in entries {
                let noff = self.add_str(ename);
                self.types.extend_from_slice(&noff.to_le_bytes());
                self.types.extend_from_slice(&val.to_le_bytes());
            }
            id
        }

        fn add_func_proto(&mut self, ret_type: u32, params: &[u32]) -> u32 {
            let proto =
                self.push_hdr("", BTF_KIND_FUNC_PROTO, params.len() as u32, false, ret_type);
            for &pty in params {
                self.types.extend_from_slice(&0u32.to_le_bytes());
                self.types.extend_from_slice(&pty.to_le_bytes());
            }
            proto
        }

        fn add_func(&mut self, name: &str, ret_type: u32, params: &[u32]) -> u32 {
            let proto = self.add_func_proto(ret_type, params);
            self.push_hdr(name, BTF_KIND_FUNC, 0, false, proto)
        }

        fn finish(self) -> Vec<u8> {
            let mut out = Vec::new();
            out.extend_from_slice(&BTF_MAGIC.to_le_bytes());
            out.push(BTF_VERSION);
            out.push(0);
            out.extend_from_slice(&24u32.to_le_bytes());
            out.extend_from_slice(&0u32.to_le_bytes());
            out.extend_from_slice(&(self.types.len() as u32).to_le_bytes());
            out.extend_from_slice(&(self.types.len() as u32).to_le_bytes());
            out.extend_from_slice(&(self.strings.len() as u32).to_le_bytes());
            out.extend_from_slice(&self.types);
            out.extend_from_slice(&self.strings);
            out
        }
    }

    fn encode_insns(insns: &[BpfInsn]) -> Vec<u8> {
        let mut out = Vec::with_capacity(insns.len() * 8);
        for insn in insns {
            out.push(insn.code);
            out.push(insn.regs);
            out.extend_from_slice(&insn.off.to_le_bytes());
            out.extend_from_slice(&insn.imm.to_le_bytes());
        }
        out
    }

    type SyntheticSection<'a> = (&'a str, u32, u64, u32, u32, Vec<u8>);

    fn build_synthetic_elf(
        extra_sections: &[SyntheticSection<'_>],
        syms: &[(&str, u8, u16, u64, u64)],
    ) -> Vec<u8> {
        let mut shstrtab = vec![0u8];
        let mut add_shstr = |s: &str| -> u32 {
            let off = shstrtab.len() as u32;
            shstrtab.extend_from_slice(s.as_bytes());
            shstrtab.push(0);
            off
        };
        let mut strtab = vec![0u8];
        let mut add_str = |s: &str| -> u32 {
            if s.is_empty() {
                return 0;
            }
            let off = strtab.len() as u32;
            strtab.extend_from_slice(s.as_bytes());
            strtab.push(0);
            off
        };

        // Section 0: NULL, 1..=N: extra_sections, N+1: .symtab, N+2: .strtab, N+3: .shstrtab
        let symtab_shndx = (1 + extra_sections.len()) as u32;
        let strtab_shndx = symtab_shndx + 1;
        let shstrtab_shndx = symtab_shndx + 2;

        let mut sym_data = vec![0u8; 24]; // null sym
        for &(name, info, shndx, value, size) in syms {
            let noff = add_str(name);
            sym_data.extend_from_slice(&noff.to_le_bytes());
            sym_data.push(info);
            sym_data.push(0);
            sym_data.extend_from_slice(&shndx.to_le_bytes());
            sym_data.extend_from_slice(&value.to_le_bytes());
            sym_data.extend_from_slice(&size.to_le_bytes());
        }

        struct Sec {
            name_off: u32,
            sh_type: u32,
            sh_flags: u64,
            sh_link: u32,
            sh_info: u32,
            data: Vec<u8>,
        }
        let mut secs = vec![Sec {
            name_off: 0,
            sh_type: 0,
            sh_flags: 0,
            sh_link: 0,
            sh_info: 0,
            data: Vec::new(),
        }];
        for (name, ty, flags, link, info, data) in extra_sections {
            let resolved_link = if *ty == SHT_REL && *link == 0 {
                symtab_shndx
            } else {
                *link
            };
            secs.push(Sec {
                name_off: add_shstr(name),
                sh_type: *ty,
                sh_flags: *flags,
                sh_link: resolved_link,
                sh_info: *info,
                data: data.clone(),
            });
        }
        secs.push(Sec {
            name_off: add_shstr(".symtab"),
            sh_type: SHT_SYMTAB,
            sh_flags: 0,
            sh_link: strtab_shndx,
            sh_info: 1,
            data: sym_data,
        });
        secs.push(Sec {
            name_off: add_shstr(".strtab"),
            sh_type: 3,
            sh_flags: 0,
            sh_link: 0,
            sh_info: 0,
            data: strtab,
        });
        let shstr_name = add_shstr(".shstrtab");
        secs.push(Sec {
            name_off: shstr_name,
            sh_type: 3,
            sh_flags: 0,
            sh_link: 0,
            sh_info: 0,
            data: shstrtab,
        });

        let mut out = vec![0u8; 64];
        let mut offsets = vec![0u64; secs.len()];
        for (i, s) in secs.iter().enumerate() {
            if s.sh_type == 0 {
                continue;
            }
            while !out.len().is_multiple_of(8) {
                out.push(0);
            }
            offsets[i] = out.len() as u64;
            out.extend_from_slice(&s.data);
        }
        while !out.len().is_multiple_of(8) {
            out.push(0);
        }
        let e_shoff = out.len() as u64;
        for (i, s) in secs.iter().enumerate() {
            out.extend_from_slice(&s.name_off.to_le_bytes());
            out.extend_from_slice(&s.sh_type.to_le_bytes());
            out.extend_from_slice(&s.sh_flags.to_le_bytes());
            out.extend_from_slice(&0u64.to_le_bytes());
            out.extend_from_slice(&offsets[i].to_le_bytes());
            out.extend_from_slice(&(s.data.len() as u64).to_le_bytes());
            out.extend_from_slice(&s.sh_link.to_le_bytes());
            out.extend_from_slice(&s.sh_info.to_le_bytes());
            out.extend_from_slice(&8u64.to_le_bytes());
            out.extend_from_slice(&0u64.to_le_bytes());
        }
        out[0..4].copy_from_slice(&ELF_MAGIC);
        out[4] = ELFCLASS64;
        out[5] = ELFDATA2LSB;
        out[6] = 1;
        out[16..18].copy_from_slice(&ET_REL.to_le_bytes());
        out[18..20].copy_from_slice(&EM_BPF.to_le_bytes());
        out[40..48].copy_from_slice(&e_shoff.to_le_bytes());
        out[58..60].copy_from_slice(&64u16.to_le_bytes());
        out[60..62].copy_from_slice(&(secs.len() as u16).to_le_bytes());
        out[62..64].copy_from_slice(&(shstrtab_shndx as u16).to_le_bytes());
        out
    }

    #[test]
    fn btf_resolves_fexit_retval_and_nested_anonymous_fields() {
        let mut b = SyntheticBtfBuilder::new();
        let t_int = b.add_int("int", 4, true);
        let t_u64 = b.add_int("u64", 8, false);
        let t_void_ptr = b.add_ptr(0);
        let t_pair = b.add_struct("pair16", 16, &[]);
        b.add_func("two_arg_fn", t_int, &[t_int, t_int]);
        b.add_func("four_arg_fn", t_int, &[t_int, t_int, t_int, t_int]);
        b.add_func("void_fn", 0, &[t_int]);
        b.add_func("struct_arg_fn", t_int, &[t_pair, t_int]);

        let t_path = b.add_struct("path", 16, &[("mnt", t_void_ptr, 0), ("dentry", t_void_ptr, 64)]);
        let t_anon = b.add_union("", 16, &[("f_flags", t_u64, 0), ("f_path", t_path, 0)]);
        b.add_struct(
            "file",
            32,
            &[("pad", t_u64, 0), ("", t_anon, 64), ("f_inode", t_void_ptr, 192)],
        );

        let bytes = b.finish();
        let btf = Btf::parse(&bytes).expect("parse synthetic BTF");

        let f2 = btf.find_func("two_arg_fn").expect("two_arg_fn");
        assert_eq!(btf.fexit_retval_offset(f2).expect("2-arg retval"), 16);
        let f4 = btf.find_func("four_arg_fn").expect("four_arg_fn");
        assert_eq!(btf.fexit_retval_offset(f4).expect("4-arg retval"), 32);
        let fv = btf.find_func("void_fn").expect("void_fn");
        assert!(btf.fexit_retval_offset(fv).is_err());
        let fs = btf.find_func("struct_arg_fn").expect("struct_arg_fn");
        assert_eq!(btf.fexit_retval_offset(fs).expect("struct-arg retval"), 24);

        let dentry = btf
            .resolve_field_path("file", "f_path.dentry")
            .expect("resolve file.f_path.dentry");
        assert_eq!(dentry.bit_offset, 128);
        assert_eq!(dentry.byte_size, 8);
        assert_eq!(
            resolve_falsim_intrinsic("__falsim_btf.offset.file.f_path.dentry", &btf, &[])
                .expect("intrinsic"),
            Some(16)
        );
        assert_eq!(
            resolve_falsim_intrinsic("__falsim_btf.field_size.file.f_path.dentry", &btf, &[])
                .expect("intrinsic"),
            Some(8)
        );
        assert_eq!(
            resolve_falsim_intrinsic("__falsim_btf.field_exists.file.f_path.dentry", &btf, &[])
                .expect("intrinsic"),
            Some(1)
        );
        assert_eq!(
            resolve_falsim_intrinsic("__falsim_btf.field_exists.file.no_such_field", &btf, &[])
                .expect("intrinsic"),
            Some(0)
        );
        assert_eq!(
            resolve_falsim_intrinsic("__falsim_btf.type_size.file", &btf, &[])
                .expect("intrinsic"),
            Some(32)
        );
        assert_eq!(
            resolve_falsim_intrinsic("__falsim_btf.type_exists.no_such_struct", &btf, &[])
                .expect("intrinsic"),
            Some(0)
        );
        assert!(
            resolve_falsim_intrinsic("__falsim_btf.offset.file.no_such_field", &btf, &[]).is_err()
        );
    }

    #[test]
    fn resolves_unlinked_clang_dot_maps_offsets_from_elf_symbols() {
        let mut b = SyntheticBtfBuilder::new();
        let t_u32 = b.add_int("u32", 4, false);
        let t_u64 = b.add_int("u64", 8, false);
        let uint_ty = |b: &mut SyntheticBtfBuilder, val: u32| -> u32 {
            let arr = b.add_array(t_u32, t_u32, val);
            b.add_ptr(arr)
        };
        let p_type_hash = uint_ty(&mut b, 1);
        let p_type_arr = uint_ty(&mut b, 2);
        let p_max_1024 = uint_ty(&mut b, 1024);
        let p_max_4 = uint_ty(&mut b, 4);
        let p_key = b.add_ptr(t_u32);
        let p_val = b.add_ptr(t_u64);
        let map1_st = b.add_struct(
            "",
            32,
            &[
                ("type", p_type_hash, 0),
                ("max_entries", p_max_1024, 64),
                ("key", p_key, 128),
                ("value", p_val, 192),
            ],
        );
        let map2_st = b.add_struct(
            "",
            32,
            &[
                ("type", p_type_arr, 0),
                ("max_entries", p_max_4, 64),
                ("key", p_key, 128),
                ("value", p_val, 192),
            ],
        );
        let v1 = b.add_var("counts", map1_st);
        let v2 = b.add_var("totals", map2_st);
        // Clang leaves both DATASEC VAR offsets at 0; ELF symtab holds 0 and 32.
        b.add_datasec(".maps", &[(v1, 0, 32), (v2, 0, 32)]);

        let btf_bytes = b.finish();
        let btf = Btf::parse(&btf_bytes).expect("parse .maps BTF");
        let elf = build_synthetic_elf(
            &[(".maps", SHT_PROGBITS, 3, 0, 0, vec![0u8; 64])],
            &[("counts", 0x11, 1, 0, 32), ("totals", 0x11, 1, 32, 32)],
        );
        let parsed = Elf64Object::parse(&elf).expect("parse elf");
        let defs = parse_btf_maps_section(&parsed, 1, &btf).expect("parse .maps");
        assert_eq!(defs.len(), 2);
        assert_eq!(defs[0].name, "counts");
        assert_eq!(defs[0].offset, 0);
        assert_eq!(defs[1].name, "totals");
        assert_eq!(defs[1].offset, 32);
    }

    #[test]
    fn validates_legacy_maps_symbol_sizes_and_rejects_nonzero_pinning() {
        let mut map_bytes = Vec::new();
        // Valid 28-byte Aya map def (pinning = 0)
        for w in [1u32, 4, 8, 64, 0, 0, 0] {
            map_bytes.extend_from_slice(&w.to_le_bytes());
        }
        let elf_ok = build_synthetic_elf(
            &[("maps", SHT_PROGBITS, 3, 0, 0, map_bytes.clone())],
            &[("ok_map", 0x11, 1, 0, 28)],
        );
        let parsed_ok = Elf64Object::parse(&elf_ok).expect("parse ok");
        let defs = parse_legacy_maps_section(&parsed_ok, 1, &parsed_ok.shdrs[1]).expect("valid");
        assert_eq!(defs.len(), 1);

        // Truncated symbol size (16 < 20) rejected.
        let elf_trunc = build_synthetic_elf(
            &[("maps", SHT_PROGBITS, 3, 0, 0, map_bytes)],
            &[("bad_map", 0x11, 1, 0, 16)],
        );
        let parsed_trunc = Elf64Object::parse(&elf_trunc).expect("parse trunc");
        assert!(parse_legacy_maps_section(&parsed_trunc, 1, &parsed_trunc.shdrs[1]).is_err());

        // Nonzero Aya pinning (pinning = 1) rejected.
        let mut pinned_bytes = Vec::new();
        for w in [1u32, 4, 8, 64, 0, 0, 1] {
            pinned_bytes.extend_from_slice(&w.to_le_bytes());
        }
        let elf_pin = build_synthetic_elf(
            &[("maps", SHT_PROGBITS, 3, 0, 0, pinned_bytes)],
            &[("pinned_map", 0x11, 1, 0, 28)],
        );
        let parsed_pin = Elf64Object::parse(&elf_pin).expect("parse pin");
        assert!(parse_legacy_maps_section(&parsed_pin, 1, &parsed_pin.shdrs[1]).is_err());
    }

    #[test]
    fn links_unrelocated_same_section_static_subprogram_calls() {
        // Entry hook calls helper_a in `.text` (via R_BPF_64_32);
        // helper_a calls static helper_b in `.text` via an unrelocated BPF_PSEUDO_CALL!
        let entry_insns = vec![
            BpfInsn {
                code: BPF_JMP | BPF_CALL,
                regs: BPF_PSEUDO_CALL << 4,
                off: 0,
                imm: -1, // reloc -> .text+0 (helper_a)
            },
            BpfInsn {
                code: BPF_JMP | BPF_EXIT,
                regs: 0,
                off: 0,
                imm: 0,
            },
        ];
        // `.text`:
        //   [0..2] helper_a: calls helper_b at insn 4 -> relative imm = 4 - (0 + 1) = +3
        //   [2..4] unused_dead: two instructions (not called, must not be appended!)
        //   [4..6] helper_b: mov r0, 7; exit
        let text_insns = vec![
            BpfInsn {
                code: BPF_JMP | BPF_CALL,
                regs: BPF_PSEUDO_CALL << 4,
                off: 0,
                imm: 3, // unrelocated call to helper_b at orig insn 4
            },
            BpfInsn {
                code: BPF_JMP | BPF_EXIT,
                regs: 0,
                off: 0,
                imm: 0,
            },
            BpfInsn {
                code: BPF_ALU64 | BPF_MOV | BPF_K,
                regs: 0,
                off: 0,
                imm: 99,
            },
            BpfInsn {
                code: BPF_JMP | BPF_EXIT,
                regs: 0,
                off: 0,
                imm: 0,
            },
            BpfInsn {
                code: BPF_ALU64 | BPF_MOV | BPF_K,
                regs: 0,
                off: 0,
                imm: 7,
            },
            BpfInsn {
                code: BPF_JMP | BPF_EXIT,
                regs: 0,
                off: 0,
                imm: 0,
            },
        ];
        let mut rel_entry = Vec::new();
        rel_entry.extend_from_slice(&0u64.to_le_bytes()); // r_offset = 0
        rel_entry.extend_from_slice(&((1u64 << 32) | (R_BPF_64_32 as u64)).to_le_bytes()); // sym 1 = .text

        let elf = build_synthetic_elf(
            &[
                ("fentry/ksys_sync", SHT_PROGBITS, SHF_EXECINSTR, 0, 0, encode_insns(&entry_insns)),
                (".text", SHT_PROGBITS, SHF_EXECINSTR, 0, 0, encode_insns(&text_insns)),
                (".relfentry/ksys_sync", SHT_REL, 0, 0, 1, rel_entry),
            ],
            &[
                (".text", STT_SECTION, 2, 0, 0),
                ("helper_a", STT_FUNC, 2, 0, 16),
                ("unused_dead", STT_FUNC, 2, 16, 16),
                ("helper_b", STT_FUNC, 2, 32, 16),
            ],
        );
        let parsed = Elf64Object::parse(&elf).expect("parse elf");
        let empty_btf_bytes = SyntheticBtfBuilder::new().finish();
        let empty_btf = Btf::parse(&empty_btf_bytes).expect("btf");

        let linked = relocate_program(
            "test",
            &parsed,
            1,
            "fentry/ksys_sync",
            None,
            None,
            &[],
            &[],
            &empty_btf,
            None,
            &[],
        )
        .expect("link subprograms");

        // Layout: [0..2] entry, [2..4] helper_a, [4..6] helper_b (unused_dead excluded!)
        assert_eq!(linked.len(), 6);
        assert_eq!(linked[0].imm, 1); // 0 + 1 + 1 = 2 (helper_a)
        assert_eq!(linked[2].imm, 1); // 2 + 1 + 1 = 4 (helper_b)
        assert_eq!(linked[4].imm, 7); // helper_b body
    }

    #[test]
    fn core_relocation_covers_bitfields_width_arrays_type_matches_and_wide_poison() {
        // Local BTF:
        // - struct sample___v1 { u32 b at +0; u64 a at +8; u32 arr[4] at +16; }
        // - struct bf { u32 flags:3 at bit 29; }
        let mut local = SyntheticBtfBuilder::new();
        let l_u32 = local.add_int("u32", 4, false);
        let l_i32 = local.add_int("i32", 4, true);
        let l_u64 = local.add_int("u64", 8, false);
        let l_arr4 = local.add_array(l_u32, l_u32, 4);
        let l_st = local.add_struct(
            "sample___v1",
            32,
            &[("b", l_u32, 0), ("a", l_u64, 64), ("arr", l_arr4, 128)],
        );
        let l_mismatch = local.add_struct("sample_check", 8, &[("x", l_i32, 0)]);
        let l_bf = local.add_bitfield_struct("bf", 4, &[("flags", l_u32, 29, 3)]);
        let l_enum = local.add_enum("mode", &[("MODE_MISSING", 1)]);
        let s_a = local.add_str("0:1");
        let s_arr3 = local.add_str("0:2:3");
        let s_bf = local.add_str("0:0");
        let s_e0 = local.add_str("0");
        let local_bytes = local.finish();
        let local_btf = Btf::parse(&local_bytes).expect("local BTF");

        // Target kernel BTF:
        // - struct sample { u64 pad; u32 a at +8 (narrowed u64 -> u32!); u32 arr[2] at +16 (shrunk 4 -> 2!); }
        // - struct sample_check { u32 x; } (unsigned instead of signed -> TYPE_MATCHES = 0!)
        // - struct bf { u32 flags:3 at bit 29; }
        let mut target = SyntheticBtfBuilder::new();
        let t_u32 = target.add_int("u32", 4, false);
        let t_u64 = target.add_int("u64", 8, false);
        let t_arr2 = target.add_array(t_u32, t_u32, 2);
        target.add_struct(
            "sample",
            24,
            &[("pad", t_u64, 0), ("a", t_u32, 64), ("arr", t_arr2, 128)],
        );
        target.add_struct("sample_check", 4, &[("x", t_u32, 0)]);
        target.add_bitfield_struct("bf", 4, &[("flags", t_u32, 29, 3)]);
        target.add_enum("mode", &[("MODE_OTHER", 9)]);
        let target_bytes = target.finish();
        let target_btf = Btf::parse(&target_bytes).expect("target BTF");

        // 1. Unsigned LDX u64 -> u32 narrows opcode BPF_DW -> BPF_W!
        let mut ldx = vec![BpfInsn {
            code: BPF_LDX | BPF_DW | BPF_MEM,
            regs: 1 << 4,
            off: 8,
            imm: 0,
        }];
        apply_core_relo(
            &mut ldx,
            0,
            1,
            &CoreRelo {
                insn_off: 0,
                type_id: l_st,
                access_str_off: s_a,
                kind: BPF_CORE_FIELD_BYTE_OFFSET,
            },
            &local_btf,
            &target_btf,
        )
        .expect("narrow unsigned ldx");
        assert_eq!(ldx[0].code, BPF_LDX | BPF_W | BPF_MEM);
        assert_eq!(ldx[0].off, 8);

        // 2. Fixed array shrunk from 4 -> 2: FIELD_EXISTS(arr[3]) == 0!
        let mut arr_chk = vec![BpfInsn {
            code: BPF_ALU64 | BPF_MOV | BPF_K,
            regs: 0,
            off: 0,
            imm: 1,
        }];
        apply_core_relo(
            &mut arr_chk,
            0,
            1,
            &CoreRelo {
                insn_off: 0,
                type_id: l_st,
                access_str_off: s_arr3,
                kind: BPF_CORE_FIELD_EXISTS,
            },
            &local_btf,
            &target_btf,
        )
        .expect("array bounds exists");
        assert_eq!(arr_chk[0].imm, 0);

        // 3. Bitfield 3 bits at bit 29 of a 32-bit word: off=0, size=4, lshift=32, rshift=61!
        let mut bf_insns = vec![
            BpfInsn {
                code: BPF_ALU64 | BPF_MOV | BPF_K,
                regs: 0,
                off: 0,
                imm: 0,
            };
            4
        ];
        for (i, kind) in [
            BPF_CORE_FIELD_BYTE_OFFSET,
            BPF_CORE_FIELD_BYTE_SIZE,
            BPF_CORE_FIELD_LSHIFT_U64,
            BPF_CORE_FIELD_RSHIFT_U64,
        ]
        .into_iter()
        .enumerate()
        {
            apply_core_relo(
                &mut bf_insns,
                i,
                4,
                &CoreRelo {
                    insn_off: (i * 8) as u32,
                    type_id: l_bf,
                    access_str_off: s_bf,
                    kind,
                },
                &local_btf,
                &target_btf,
            )
            .expect("bitfield relo");
        }
        assert_eq!(bf_insns[0].imm, 0);
        assert_eq!(bf_insns[1].imm, 4);
        assert_eq!(bf_insns[2].imm, 32);
        assert_eq!(bf_insns[3].imm, 61);

        // 4. Structural TYPE_MATCHES rejects signedness mismatch (`i32` vs `u32`).
        let mut tm = vec![BpfInsn {
            code: BPF_ALU64 | BPF_MOV | BPF_K,
            regs: 0,
            off: 0,
            imm: 1,
        }];
        apply_core_relo(
            &mut tm,
            0,
            1,
            &CoreRelo {
                insn_off: 0,
                type_id: l_mismatch,
                access_str_off: s_e0,
                kind: BPF_CORE_TYPE_MATCHES,
            },
            &local_btf,
            &target_btf,
        )
        .expect("type_matches");
        assert_eq!(tm[0].imm, 0);

        // 5. Missing 64-bit LD_IMM64 poisons BOTH instruction slots.
        let mut wide = vec![
            BpfInsn {
                code: BPF_LD | BPF_DW | BPF_IMM,
                regs: 0,
                off: 0,
                imm: 1,
            },
            BpfInsn {
                code: 0,
                regs: 0,
                off: 0,
                imm: 0,
            },
        ];
        apply_core_relo(
            &mut wide,
            0,
            2,
            &CoreRelo {
                insn_off: 0,
                type_id: l_enum,
                access_str_off: s_e0,
                kind: BPF_CORE_ENUMVAL_VALUE,
            },
            &local_btf,
            &target_btf,
        )
        .expect("poison wide ld_imm64");
        assert_eq!(wide[0].code, BPF_JMP | BPF_CALL);
        assert_eq!(wide[0].imm, BPF_CORE_POISON_IMM);
        assert_eq!(wide[1].code, BPF_JMP | BPF_CALL);
        assert_eq!(wide[1].imm, BPF_CORE_POISON_IMM);

        // 6. Narrow byte load (`LDX_B`) from local `u64` when target is `u32` must fail
        //    instead of silently widening `LDX_B` to `LDX_W`.
        let mut narrow_ldx = vec![BpfInsn {
            code: BPF_LDX | BPF_B | BPF_MEM,
            regs: 1 << 4,
            off: 8,
            imm: 0,
        }];
        assert!(
            apply_core_relo(
                &mut narrow_ldx,
                0,
                1,
                &CoreRelo {
                    insn_off: 0,
                    type_id: l_st,
                    access_str_off: s_a,
                    kind: BPF_CORE_FIELD_BYTE_OFFSET,
                },
                &local_btf,
                &target_btf,
            )
            .is_err()
        );
    }

    #[test]
    fn core_bitfield_realigns_on_width_doubling_and_rejects_unalignable_span() {
        // Packed 2-bit field at bit 15 with byte storage (1B):
        // libbpf doubles 1 -> 2 (re-align off=0, 17 > 16) -> 4 (re-align off=0, 17 <= 32):
        // byte_off=0, read_sz=4, lshift=64-(15+2)=47, rshift=62.
        let packed = BtfFieldInfo {
            bit_offset: 15,
            bitfield_size: 2,
            byte_size: 1,
            is_signed: false,
            type_id: 1,
        };
        assert_eq!(calc_core_field_access(packed).unwrap(), (0, 4, 47, 62));

        // 2-bit field spanning bits 63 and 64 cannot fit any aligned <= 8-byte read.
        let spanning = BtfFieldInfo {
            bit_offset: 63,
            bitfield_size: 2,
            byte_size: 1,
            is_signed: false,
            type_id: 1,
        };
        assert!(calc_core_field_access(spanning).is_err());
    }

    #[test]
    fn core_type_matches_handles_self_ref_ptrs_enums_func_proto_and_field_compat() {
        // Build local BTF with:
        // - self-referential `struct list_head { struct list_head *next; }`
        // - `struct holder { struct foo *p; }`
        // - `struct kind_swap { u32 val; }`
        // - `enum color { RED = 1 }` (value differs in target, symbol exists -> matches!)
        // - `fn(u32) -> u32` vs `fn(u64) -> u32` func_proto
        let mut local = SyntheticBtfBuilder::new();
        let l_u32 = local.add_int("u32", 4, false);
        let _l_u64 = local.add_int("u64", 8, false);
        // Reserve id for list_head_ptr (id 3) pointing to list_head (id 4).
        let l_list_ptr = local.add_ptr(4);
        let l_list = local.add_struct("list_head", 8, &[("next", l_list_ptr, 0)]);
        assert_eq!(l_list, 4);
        let l_foo = local.add_struct("foo", 4, &[("a", l_u32, 0)]);
        let l_foo_ptr = local.add_ptr(l_foo);
        let l_holder = local.add_struct("holder", 8, &[("p", l_foo_ptr, 0)]);
        let l_swap = local.add_struct("kind_swap", 4, &[("val", l_u32, 0)]);
        let l_enum = local.add_enum("color", &[("RED", 1)]);
        let l_proto = local.add_func_proto(l_u32, &[l_u32]);
        let l_proto_ptr = local.add_ptr(l_proto);
        let l_cb = local.add_struct("cb_wrap", 8, &[("cb", l_proto_ptr, 0)]);
        let l_proto_foo = local.add_func_proto(l_u32, &[l_foo]);
        let l_proto_foo_ptr = local.add_ptr(l_proto_foo);
        let l_cb_foo = local.add_struct("cb_foo", 8, &[("cb", l_proto_foo_ptr, 0)]);
        let l_void_ptr = local.add_ptr(0);
        let l_vp_wrap = local.add_struct("vp_wrap", 8, &[("p", l_void_ptr, 0)]);
        let l_task_state = local.add_enum("task_state", &[("RUNNING", 0)]);
        let l_state_wrap = local.add_struct("state_wrap", 4, &[("state", l_task_state, 0)]);
        let l_u8 = local.add_int("u8", 1, false);
        let l_bad_bf = local.add_bitfield_struct("bad_bf", 10, &[("bits", l_u8, 63, 2)]);
        let s_f0 = local.add_str("0:0");
        let l_bytes = local.finish();
        let l_btf = Btf::parse(&l_bytes).expect("local BTF");

        let mut target = SyntheticBtfBuilder::new();
        let t_u32 = target.add_int("u32", 4, false);
        let t_u64 = target.add_int("u64", 8, false);
        let t_list_ptr = target.add_ptr(4);
        let t_list = target.add_struct("list_head", 8, &[("next", t_list_ptr, 0)]);
        assert_eq!(t_list, 4);
        let t_bar = target.add_struct("bar", 4, &[("a", t_u32, 0)]);
        let t_bar_ptr = target.add_ptr(t_bar);
        let t_holder = target.add_struct("holder", 8, &[("p", t_bar_ptr, 0)]);
        let t_void_ptr = target.add_ptr(0);
        let _t_swap = target.add_struct("kind_swap", 8, &[("val", t_void_ptr, 0)]);
        let t_enum = target.add_enum("color", &[("RED", 99), ("BLUE", 100)]);
        let t_proto_bad = target.add_func_proto(t_u32, &[t_u64]);
        let t_proto_bad_ptr = target.add_ptr(t_proto_bad);
        let t_cb = target.add_struct("cb_wrap", 8, &[("cb", t_proto_bad_ptr, 0)]);
        // Same-name `struct foo` with different members inside function-pointer param
        // matches because `behind_ptr` propagates through `FUNC_PROTO`; `struct bar`
        // with identical layout does NOT match because names differ.
        let t_foo_diff = target.add_struct("foo", 8, &[("other", t_u64, 0)]);
        let t_proto_foo_diff = target.add_func_proto(t_u32, &[t_foo_diff]);
        let t_proto_foo_diff_ptr = target.add_ptr(t_proto_foo_diff);
        let t_cb_foo = target.add_struct("cb_foo", 8, &[("cb", t_proto_foo_diff_ptr, 0)]);
        let t_proto_bar = target.add_func_proto(t_u32, &[t_bar]);
        let t_vp_wrap = target.add_struct("vp_wrap", 8, &[("p", t_bar_ptr, 0)]);
        let t_io_state = target.add_enum("io_state", &[("IDLE", 0)]);
        let _t_state_wrap = target.add_struct("state_wrap", 4, &[("state", t_io_state, 0)]);
        let t_u8 = target.add_int("u8", 1, false);
        let _t_bad_bf = target.add_bitfield_struct("bad_bf", 10, &[("bits", t_u8, 0, 2)]);
        let t_bytes = target.finish();
        let t_btf = Btf::parse(&t_bytes).expect("target BTF");

        // Self-referential `list_head` must match without exhausting recursion depth.
        assert!(btf_types_match(&l_btf, l_list, &t_btf, t_list, false, 0));
        // Pointees with different struct names (`foo *` vs `bar *`) must NOT match.
        assert!(!btf_types_match(&l_btf, l_holder, &t_btf, t_holder, false, 0));
        // Enum matches by symbol membership + base name + byte size even when value shifted.
        assert!(btf_types_match(&l_btf, l_enum, &t_btf, t_enum, false, 0));
        // FUNC_PROTO parameter type mismatch (`u32` vs `u64`) must NOT match.
        assert!(!btf_types_match(&l_btf, l_cb, &t_btf, t_cb, false, 0));
        // Pointer context propagates through FUNC_PROTO: same-name `struct foo` matches.
        assert!(btf_types_match(&l_btf, l_cb_foo, &t_btf, t_cb_foo, false, 0));
        // Direct by-value FUNC_PROTO rejects `struct foo` vs same-layout `struct bar`.
        assert!(!btf_types_match(
            &l_btf,
            l_proto_foo,
            &t_btf,
            t_proto_bar,
            false,
            0
        ));
        // `void *` must NOT match `struct bar *`.
        assert!(!btf_types_match(&l_btf, l_vp_wrap, &t_btf, t_vp_wrap, false, 0));

        // Local `u32 val` replaced by target `void *val` must fail `FIELD_EXISTS` (0).
        let mut exists = vec![BpfInsn {
            code: BPF_ALU64 | BPF_MOV | BPF_K,
            regs: 0,
            off: 0,
            imm: 1,
        }];
        apply_core_relo(
            &mut exists,
            0,
            1,
            &CoreRelo {
                insn_off: 0,
                type_id: l_swap,
                access_str_off: s_f0,
                kind: BPF_CORE_FIELD_EXISTS,
            },
            &l_btf,
            &t_btf,
        )
        .expect("field exists on incompatible kind");
        assert_eq!(exists[0].imm, 0);

        // Unrelated named enum (`enum task_state` vs `enum io_state`) must fail `FIELD_EXISTS` (0).
        let mut enum_exists = vec![BpfInsn {
            code: BPF_ALU64 | BPF_MOV | BPF_K,
            regs: 0,
            off: 0,
            imm: 1,
        }];
        apply_core_relo(
            &mut enum_exists,
            0,
            1,
            &CoreRelo {
                insn_off: 0,
                type_id: l_state_wrap,
                access_str_off: s_f0,
                kind: BPF_CORE_FIELD_EXISTS,
            },
            &l_btf,
            &t_btf,
        )
        .expect("field exists on unrelated named enum");
        assert_eq!(enum_exists[0].imm, 0);

        // Invalid local bitfield span (bits 63..65 in 1B storage) must fail in
        // `apply_core_relo` even when the target field is aligned at bit 0.
        let mut bad_bf_ldx = vec![BpfInsn {
            code: BPF_LDX | BPF_B | BPF_MEM,
            regs: 1 << 4,
            off: 0,
            imm: 0,
        }];
        assert!(
            apply_core_relo(
                &mut bad_bf_ldx,
                0,
                1,
                &CoreRelo {
                    insn_off: 0,
                    type_id: l_bad_bf,
                    access_str_off: s_f0,
                    kind: BPF_CORE_FIELD_BYTE_OFFSET,
                },
                &l_btf,
                &t_btf,
            )
            .is_err()
        );
    }

    #[test]
    fn core_scalar_names_anon_boundaries_and_flavor_parsing_match_libbpf() {
        // Flavor suffix parsing: only strip the last `___` bounded on both sides by non-`_`.
        assert_eq!(essential_name("___task_state"), "___task_state");
        assert_eq!(essential_name("foo____bar"), "foo____bar");
        assert_eq!(essential_name("sample___v1"), "sample");
        assert_eq!(essential_name("foo___a___b"), "foo___a");

        let mut local = SyntheticBtfBuilder::new();
        let l_ulong = local.add_int("unsigned long", 8, false);
        let l_u32 = local.add_int("u32", 4, false);
        let l_scalar_wrap = local.add_struct("scalar_wrap", 8, &[("n", l_ulong, 0)]);
        let l_anon_ptee = local.add_struct("", 4, &[("a", l_u32, 0)]);
        let l_anon_ptr = local.add_ptr(l_anon_ptee);
        let l_ptr_wrap = local.add_struct("ptr_wrap", 8, &[("p", l_anon_ptr, 0)]);
        let l_anon_u = local.add_union("", 4, &[("x", l_u32, 0)]);
        let l_val_wrap = local.add_struct("val_wrap", 4, &[("", l_anon_u, 0)]);
        let l_leading_enum = local.add_enum("___task_state", &[("RUNNING", 0)]);
        let l_enum_wrap = local.add_struct("enum_wrap", 4, &[("state", l_leading_enum, 0)]);
        let s_f0 = local.add_str("0:0");
        let l_bytes = local.finish();
        let l_btf = Btf::parse(&l_bytes).expect("local BTF");

        let mut target = SyntheticBtfBuilder::new();
        let t_ullong = target.add_int("unsigned long long", 8, false);
        let t_u32 = target.add_int("u32", 4, false);
        let t_scalar_wrap = target.add_struct("scalar_wrap", 8, &[("n", t_ullong, 0)]);
        let t_anon_ptee = target.add_struct("", 4, &[("b", t_u32, 0)]);
        let t_anon_ptr = target.add_ptr(t_anon_ptee);
        let t_ptr_wrap = target.add_struct("ptr_wrap", 8, &[("p", t_anon_ptr, 0)]);
        let t_val_wrap = target.add_struct("val_wrap", 4, &[("x", t_u32, 0)]);
        let t_io_enum = target.add_enum("io_state", &[("IDLE", 0)]);
        let _t_enum_wrap = target.add_struct("enum_wrap", 4, &[("state", t_io_enum, 0)]);
        let t_bytes = target.finish();
        let t_btf = Btf::parse(&t_bytes).expect("target BTF");

        // Same-width scalars with different names (`unsigned long` vs `unsigned long long`) differ.
        assert!(!btf_types_match(
            &l_btf,
            l_scalar_wrap,
            &t_btf,
            t_scalar_wrap,
            false,
            0
        ));
        // Anonymous composite behind a pointer matches without recursing into pointee members.
        assert!(btf_types_match(
            &l_btf,
            l_ptr_wrap,
            &t_btf,
            t_ptr_wrap,
            false,
            0
        ));
        // By-value anonymous union containing `x` does NOT match a direct field `x`.
        assert!(!btf_types_match(
            &l_btf,
            l_val_wrap,
            &t_btf,
            t_val_wrap,
            false,
            0
        ));
        // Leading `___` (`enum ___task_state`) is named, not anonymous, so it
        // must NOT match `enum io_state`.
        let mut exists = vec![BpfInsn {
            code: BPF_ALU64 | BPF_MOV | BPF_K,
            regs: 0,
            off: 0,
            imm: 1,
        }];
        apply_core_relo(
            &mut exists,
            0,
            1,
            &CoreRelo {
                insn_off: 0,
                type_id: l_enum_wrap,
                access_str_off: s_f0,
                kind: BPF_CORE_FIELD_EXISTS,
            },
            &l_btf,
            &t_btf,
        )
        .expect("leading ___ enum check");
        assert_eq!(exists[0].imm, 0);
    }

    #[test]
    fn rejects_out_of_section_relocations_and_malformed_btf() {
        let insns = vec![BpfInsn {
            code: BPF_JMP | BPF_EXIT,
            regs: 0,
            off: 0,
            imm: 0,
        }];
        // Out-of-bounds SHT_REL at offset 8 for an 8-byte section must be rejected.
        let mut bad_rel = Vec::new();
        bad_rel.extend_from_slice(&8u64.to_le_bytes());
        bad_rel.extend_from_slice(&(R_BPF_64_32 as u64).to_le_bytes());
        let elf = build_synthetic_elf(
            &[
                ("fentry/ksys_sync", SHT_PROGBITS, SHF_EXECINSTR, 0, 0, encode_insns(&insns)),
                (".relfentry/ksys_sync", SHT_REL, 0, 0, 1, bad_rel),
            ],
            &[],
        );
        let parsed = Elf64Object::parse(&elf).expect("parse elf");
        assert!(validate_relocation_bounds("bad", &parsed, &[]).is_err());

        // Malformed .BTF.ext with bad rec_size rejected.
        let mut b = SyntheticBtfBuilder::new();
        b.add_int("u32", 4, false);
        let valid = b.finish();
        assert!(Btf::parse(&valid[..valid.len() - 1]).is_err());
        let btf = Btf::parse(&valid).expect("valid");
        let mut ext = vec![0u8; 36];
        ext[0..2].copy_from_slice(&BTF_MAGIC.to_le_bytes());
        ext[2] = BTF_VERSION;
        ext[4..8].copy_from_slice(&32u32.to_le_bytes());
        ext[24..28].copy_from_slice(&0u32.to_le_bytes());
        ext[28..32].copy_from_slice(&4u32.to_le_bytes());
        ext[32..36].copy_from_slice(&8u32.to_le_bytes());
        assert!(parse_btf_ext_core_relos(&ext, &btf).is_err());
    }

    #[test]
    fn tgid_tracker_bytecode_ends_with_exit_and_balanced_jumps() {
        let exec = build_exec_tracker_insns(7, &["cladefsd".into(), "worker".into()]);
        assert_eq!(exec.last().expect("non-empty").code, BPF_JMP | BPF_EXIT);
        let fork = build_fork_tracker_insns(7, 1280);
        assert_eq!(fork.last().expect("non-empty").code, BPF_JMP | BPF_EXIT);
        let exit = build_exit_tracker_insns(7, 1280, 1400, 16);
        assert_eq!(exit.last().expect("non-empty").code, BPF_JMP | BPF_EXIT);
    }

    #[test]
    fn parse_uprobe_section_names_and_resolve_gopclntab() {
        assert_eq!(
            parse_section_attach(
                "uprobe//usr/local/bin/etcd:go.etcd.io/etcd/server/v3/wal.(*WAL).Save"
            ),
            Some(AttachKind::Uprobe {
                path: "/usr/local/bin/etcd",
                target: "go.etcd.io/etcd/server/v3/wal.(*WAL).Save",
            })
        );
        // Aya 0.4 strips the leading slash from uprobe section paths.
        assert_eq!(
            parse_section_attach("uprobe/usr/bin/app:os.doInRoot[go.shape.struct {}]"),
            Some(AttachKind::Uprobe {
                path: "usr/bin/app",
                target: "os.doInRoot[go.shape.struct {}]",
            })
        );
        assert_eq!(
            parse_section_attach("uretprobe//bin/app:foo::bar"),
            Some(AttachKind::Uretprobe {
                path: "/bin/app",
                target: "foo::bar",
            })
        );
        assert_eq!(parse_section_attach("uprobe/./app:sym"), None);
        assert_eq!(parse_section_attach("uprobe/../app:sym"), None);
        assert_eq!(parse_section_attach("uprobe/:sym"), None);
        assert_eq!(parse_section_attach("uprobe//bin/app:"), None);

        // Synthetic Go 1.20+ `.gopclntab` with one function.
        let func_name = b"go.etcd.io/etcd/server/v3/wal.(*WAL).Save\0";
        let funcname_off = 72u64;
        let pcln_off = (72 + func_name.len() + 7) & !7;
        let mut pc = vec![0u8; pcln_off + 16 + 8];
        pc[0..4].copy_from_slice(&GO_PCLN_MAGIC_120.to_le_bytes());
        pc[7] = 8; // ptr_size
        pc[8..16].copy_from_slice(&1u64.to_le_bytes()); // nfunc
        pc[24..32].copy_from_slice(&0x401000u64.to_le_bytes()); // textStart
        pc[32..40].copy_from_slice(&funcname_off.to_le_bytes());
        pc[64..72].copy_from_slice(&(pcln_off as u64).to_le_bytes());
        pc[72..72 + func_name.len()].copy_from_slice(func_name);
        // ftab[0]: entryOff = 0x1200, funcOff = 16
        pc[pcln_off..pcln_off + 4].copy_from_slice(&0x1200u32.to_le_bytes());
        pc[pcln_off + 4..pcln_off + 8].copy_from_slice(&16u32.to_le_bytes());
        // _func at pcln_off + 16: entryOff=0x1200, nameOff=0
        pc[pcln_off + 16..pcln_off + 20].copy_from_slice(&0x1200u32.to_le_bytes());
        pc[pcln_off + 20..pcln_off + 24].copy_from_slice(&0i32.to_le_bytes());

        let vaddr = find_gopclntab_symbol_vaddr(
            &pc,
            0x401000,
            "go.etcd.io/etcd/server/v3/wal.(*WAL).Save",
        );
        assert_eq!(vaddr, Some(0x402200));
        assert_eq!(
            vaddr_to_file_offset(&[(0x401000, 0x1000, 0x20000)], 0x30000, 0x402200),
            Some(0x2200)
        );
        // Out-of-file offset must be rejected even if p_filesz covers it.
        assert_eq!(
            vaddr_to_file_offset(&[(0x401000, 0x1000, 0x20000)], 0x2000, 0x402200),
            None
        );

        // Malformed .gopclntab fails closed to None.
        let mut bad_magic = pc.clone();
        bad_magic[0..4].copy_from_slice(&0xdead_beefu32.to_le_bytes());
        assert_eq!(
            find_gopclntab_symbol_vaddr(&bad_magic, 0x401000, "x"),
            None
        );
        assert_eq!(find_gopclntab_symbol_vaddr(&pc[..16], 0x401000, "x"), None);
        let mut huge_nfunc = pc.clone();
        huge_nfunc[8..16].copy_from_slice(&u64::MAX.to_le_bytes());
        assert_eq!(
            find_gopclntab_symbol_vaddr(&huge_nfunc, 0x401000, "x"),
            None
        );

        // ELF .symtab symbol resolution requires STT_FUNC and rejects STT_NOTYPE data labels.
        let mut strtab = Vec::new();
        strtab.push(0);
        let fn_name_off = strtab.len() as u32;
        strtab.extend_from_slice(b"uprobe_stage_one\0");
        let data_name_off = strtab.len() as u32;
        strtab.extend_from_slice(b"data_label\0");
        let mut symtab = vec![0u8; 72];
        // Entry 1: defined STT_FUNC at vaddr 0x401234.
        symtab[24..28].copy_from_slice(&fn_name_off.to_le_bytes());
        symtab[28] = (1 << 4) | STT_FUNC;
        symtab[30..32].copy_from_slice(&1u16.to_le_bytes());
        symtab[32..40].copy_from_slice(&0x401234u64.to_le_bytes());
        // Entry 2: defined STT_NOTYPE (must NOT match).
        symtab[48..52].copy_from_slice(&data_name_off.to_le_bytes());
        symtab[52] = 1 << 4;
        symtab[54..56].copy_from_slice(&2u16.to_le_bytes());
        symtab[56..64].copy_from_slice(&0x600000u64.to_le_bytes());
        assert_eq!(
            find_elf_symbol_vaddr(&symtab, 24, &strtab, "uprobe_stage_one"),
            Some(0x401234)
        );
        assert_eq!(find_elf_symbol_vaddr(&symtab, 24, &strtab, "data_label"), None);
        assert_eq!(
            find_elf_symbol_vaddr(&symtab, 24, &strtab, "missing_symbol"),
            None
        );

        // Missing binary returns Ok(None); out-of-file 0x offset and truncated ELF fail closed.
        assert!(
            open_and_resolve_uprobe_offset(Path::new("/nonexistent/falsim/uprobe/bin"), "fn")
                .expect("missing binary should skip")
                .is_none()
        );
        let tmp = std::env::temp_dir().join(format!(
            "falsim-uprobe-bad-elf-{}.bin",
            std::process::id()
        ));
        fs::write(&tmp, b"short").expect("write short file");
        assert!(open_and_resolve_uprobe_offset(&tmp, "fn").is_err());
        assert!(open_and_resolve_uprobe_offset(&tmp, "0x100").is_err());
        let _ = fs::remove_file(&tmp);
    }

    #[test]
    fn resolves_stripped_externally_linked_go_pie_text_base_and_rejects_malformed_elfs() {
        // Build a synthetic stripped externally linked Go PIE where:
        // - `.text` starts at vaddr 0x44b440 (e.g. C startup code first),
        // - Go's `runtime.moduledata` (via `.rela.dyn` R_X86_64_RELATIVE) sets
        //   Go text_base (`minpc`) = 0x44b540, maxpc = 0x450000,
        // - `main.main` has entryOff = 0x100 -> vaddr 0x44b640, file offset 0x1200.
        let pid = std::process::id();
        let tmp = std::env::temp_dir().join(format!("falsim-go-pie-{pid}.elf"));

        let text_vaddr = 0x44b440u64;
        let text_foff = 0x1000u64;
        let go_minpc = 0x44b540u64;
        let go_maxpc = 0x450000u64;
        let pcln_vaddr = 0x500000u64;
        let mod_vaddr = 0x600000u64;

        let func_name = b"main.main\0";
        let funcname_off = 72u64;
        let cu_off = 88u64;
        let filetab_off = 96u64;
        let pcln_off = 104u64;
        let mut pcln = vec![0u8; 160];
        pcln[0..4].copy_from_slice(&GO_PCLN_MAGIC_120.to_le_bytes());
        pcln[7] = 8;
        pcln[8..16].copy_from_slice(&1u64.to_le_bytes()); // nfunc = 1
        pcln[24..32].copy_from_slice(&0u64.to_le_bytes()); // textStart = 0 (PIE)
        pcln[32..40].copy_from_slice(&funcname_off.to_le_bytes());
        pcln[40..48].copy_from_slice(&cu_off.to_le_bytes());
        pcln[48..56].copy_from_slice(&filetab_off.to_le_bytes());
        pcln[64..72].copy_from_slice(&pcln_off.to_le_bytes());
        pcln[72..72 + func_name.len()].copy_from_slice(func_name);
        // ftab[0]: entryOff = 0x100, funcOff = 16
        pcln[104..108].copy_from_slice(&0x100u32.to_le_bytes());
        pcln[108..112].copy_from_slice(&16u32.to_le_bytes());
        // _func at pcln_off + 16: entryOff=0x100, nameOff=0
        pcln[120..124].copy_from_slice(&0x100u32.to_le_bytes());
        pcln[124..128].copy_from_slice(&0i32.to_le_bytes());

        // `.go.module`: non-relocated fields written directly (ftab.len = nfunc+1 = 2);
        // pointer fields populated by `.rela.dyn` R_X86_64_RELATIVE entries.
        let mut gomod = vec![0u8; GO_MODDATA_BYTES];
        gomod[136..144].copy_from_slice(&2u64.to_le_bytes());

        let relocs: &[(u64, u64)] = &[
            (mod_vaddr, pcln_vaddr),
            (mod_vaddr + 8, pcln_vaddr + funcname_off),
            (mod_vaddr + 32, pcln_vaddr + cu_off),
            (mod_vaddr + 56, pcln_vaddr + filetab_off),
            (mod_vaddr + 128, pcln_vaddr + pcln_off),
            (mod_vaddr + 160, go_minpc),
            (mod_vaddr + 168, go_maxpc),
        ];
        let mut rela = Vec::with_capacity(relocs.len() * 24);
        for &(roff, raddend) in relocs {
            rela.extend_from_slice(&roff.to_le_bytes());
            rela.extend_from_slice(&(R_X86_64_RELATIVE as u64).to_le_bytes());
            rela.extend_from_slice(&raddend.to_le_bytes());
        }

        let mut shstrtab = vec![0u8];
        let mut add_str = |s: &str| -> u32 {
            let off = shstrtab.len() as u32;
            shstrtab.extend_from_slice(s.as_bytes());
            shstrtab.push(0);
            off
        };
        let n_text = add_str(".text");
        let n_pcln = add_str(".gopclntab");
        let n_gomod = add_str(".go.module");
        let n_rela = add_str(".rela.dyn");
        let n_interp = add_str(".interp");
        let n_shstr = add_str(".shstrtab");

        let mut img = vec![0u8; 0x3000];
        let phoff = 64u64;
        // 2 PT_LOAD headers: executable `.text` + non-executable data.
        let write_phdr = |buf: &mut [u8], idx: usize, flags: u32, off: u64, vaddr: u64, sz: u64| {
            let b = phoff as usize + idx * 56;
            buf[b..b + 4].copy_from_slice(&PT_LOAD.to_le_bytes());
            buf[b + 4..b + 8].copy_from_slice(&flags.to_le_bytes());
            buf[b + 8..b + 16].copy_from_slice(&off.to_le_bytes());
            buf[b + 16..b + 24].copy_from_slice(&vaddr.to_le_bytes());
            buf[b + 32..b + 40].copy_from_slice(&sz.to_le_bytes());
            buf[b + 40..b + 48].copy_from_slice(&sz.to_le_bytes());
        };
        write_phdr(&mut img, 0, PF_X | 0x4, text_foff, text_vaddr, 0x1000);
        write_phdr(&mut img, 1, 0x6, 0x2000, mod_vaddr, 0x400);

        let pcln_foff = 0x2100usize;
        let gomod_foff = 0x2200usize;
        let rela_foff = 0x2300usize;
        let interp_foff = 0x2500usize;
        let shstr_foff = 0x2540usize;
        img[pcln_foff..pcln_foff + pcln.len()].copy_from_slice(&pcln);
        img[gomod_foff..gomod_foff + gomod.len()].copy_from_slice(&gomod);
        img[rela_foff..rela_foff + rela.len()].copy_from_slice(&rela);
        img[interp_foff..interp_foff + 10].copy_from_slice(b"/lib/ld.so");
        img[shstr_foff..shstr_foff + shstrtab.len()].copy_from_slice(&shstrtab);

        let shoff = 0x2600usize;
        let write_shdr = |buf: &mut [u8],
                          idx: usize,
                          name: u32,
                          stype: u32,
                          addr: u64,
                          off: u64,
                          size: u64| {
            let b = shoff + idx * 64;
            buf[b..b + 4].copy_from_slice(&name.to_le_bytes());
            buf[b + 4..b + 8].copy_from_slice(&stype.to_le_bytes());
            buf[b + 16..b + 24].copy_from_slice(&addr.to_le_bytes());
            buf[b + 24..b + 32].copy_from_slice(&off.to_le_bytes());
            buf[b + 32..b + 40].copy_from_slice(&size.to_le_bytes());
        };
        write_shdr(&mut img, 1, n_text, SHT_PROGBITS, text_vaddr, text_foff, 0x1000);
        write_shdr(
            &mut img,
            2,
            n_pcln,
            SHT_PROGBITS,
            pcln_vaddr,
            pcln_foff as u64,
            pcln.len() as u64,
        );
        write_shdr(
            &mut img,
            3,
            n_gomod,
            SHT_PROGBITS,
            mod_vaddr,
            gomod_foff as u64,
            gomod.len() as u64,
        );
        write_shdr(
            &mut img,
            4,
            n_rela,
            SHT_RELA,
            0,
            rela_foff as u64,
            rela.len() as u64,
        );
        write_shdr(&mut img, 5, n_interp, SHT_PROGBITS, 0, interp_foff as u64, 10);
        write_shdr(
            &mut img,
            6,
            n_shstr,
            3,
            0,
            shstr_foff as u64,
            shstrtab.len() as u64,
        );

        img[0..4].copy_from_slice(&ELF_MAGIC);
        img[4] = ELFCLASS64;
        img[5] = ELFDATA2LSB;
        img[16..18].copy_from_slice(&ET_DYN.to_le_bytes());
        img[32..40].copy_from_slice(&phoff.to_le_bytes());
        img[40..48].copy_from_slice(&(shoff as u64).to_le_bytes());
        img[54..56].copy_from_slice(&56u16.to_le_bytes());
        img[56..58].copy_from_slice(&2u16.to_le_bytes());
        img[58..60].copy_from_slice(&64u16.to_le_bytes());
        img[60..62].copy_from_slice(&7u16.to_le_bytes());
        img[62..64].copy_from_slice(&6u16.to_le_bytes());

        fs::write(&tmp, &img).expect("write synthetic PIE");
        let (_, foff) = open_and_resolve_uprobe_offset(&tmp, "main.main")
            .expect("resolve Go PIE")
            .expect("find main.main");
        // Expected: (0x44b540 + 0x100) - 0x44b440 + 0x1000 = 0x1200 (NOT 0x1100!).
        assert_eq!(foff, 0x1200);

        // Internally linked Go `-buildmode=pie` emits `.data.rel.ro.gopclntab`
        // and places moduledata in `.data.rel.ro` (or `.noptrdata`). Verify
        // that spelling resolves identically.
        let mut internal_pie = img.clone();
        let mut internal_shstr = vec![0u8];
        let mut push_s = |s: &str| -> u32 {
            let o = internal_shstr.len() as u32;
            internal_shstr.extend_from_slice(s.as_bytes());
            internal_shstr.push(0);
            o
        };
        let is_text = push_s(".text");
        let is_pcln = push_s(".data.rel.ro.gopclntab");
        let is_relro = push_s(".data.rel.ro");
        let is_rela = push_s(".rela.dyn");
        let is_interp = push_s(".interp");
        let is_shstr = push_s(".shstrtab");
        let new_shstr_foff = internal_pie.len();
        internal_pie.extend_from_slice(&internal_shstr);
        for (idx, name_off) in [
            (1usize, is_text),
            (2, is_pcln),
            (3, is_relro),
            (4, is_rela),
            (5, is_interp),
            (6, is_shstr),
        ] {
            let b = shoff + idx * 64;
            internal_pie[b..b + 4].copy_from_slice(&name_off.to_le_bytes());
        }
        let b6 = shoff + 6 * 64;
        internal_pie[b6 + 24..b6 + 32].copy_from_slice(&(new_shstr_foff as u64).to_le_bytes());
        internal_pie[b6 + 32..b6 + 40]
            .copy_from_slice(&(internal_shstr.len() as u64).to_le_bytes());
        fs::write(&tmp, &internal_pie).expect("write internal PIE");
        let (_, internal_foff) = open_and_resolve_uprobe_offset(&tmp, "main.main")
            .expect("resolve internally linked Go PIE")
            .expect("find main.main in .data.rel.ro.gopclntab");
        assert_eq!(internal_foff, 0x1200);

        // If `.rela.dyn` is wiped on an externally linked PIE (`.interp` present),
        // we must fail closed rather than silently guessing `.text.sh_addr`.
        let mut ambiguous = img.clone();
        ambiguous[rela_foff..rela_foff + rela.len()].fill(0);
        fs::write(&tmp, &ambiguous).expect("write ambiguous PIE");
        assert!(open_and_resolve_uprobe_offset(&tmp, "main.main").is_err());

        // Malformed oversized section size must fail closed without allocating.
        let mut bad_size = img;
        let b = shoff + 2 * 64;
        bad_size[b + 32..b + 40].copy_from_slice(&u64::MAX.to_le_bytes());
        fs::write(&tmp, &bad_size).expect("write oversized section ELF");
        assert!(open_and_resolve_uprobe_offset(&tmp, "main.main").is_err());

        let _ = fs::remove_file(&tmp);
    }

    #[test]
    fn root_confined_path_resolution_handles_dir_symlinks_dotdot_and_loops() {
        let base = std::env::temp_dir().join(format!("falsim-root-resolve-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(base.join("usr/bin")).expect("mkdir usr/bin");
        fs::create_dir_all(base.join("opt/real")).expect("mkdir opt/real");
        fs::write(base.join("opt/real/app"), b"bin").expect("write app");

        // Absolute directory symlink inside root: `/bin -> /usr/bin`
        std::os::unix::fs::symlink("/usr/bin", base.join("bin")).expect("symlink /bin");
        // Relative file symlink with `..` escaping attempts clamped at root:
        std::os::unix::fs::symlink("../../../../../opt/real/app", base.join("usr/bin/app"))
            .expect("symlink app");
        // Symlink loop: `/loop_a -> /loop_b`, `/loop_b -> /loop_a`
        std::os::unix::fs::symlink("/loop_b", base.join("loop_a")).expect("symlink loop_a");
        std::os::unix::fs::symlink("/loop_a", base.join("loop_b")).expect("symlink loop_b");

        let root_str = base.to_str().expect("utf8 tmp root");
        let resolved = resolve_path_in_root(root_str, "/bin/app")
            .expect("resolve /bin/app")
            .expect("found /bin/app");
        assert_eq!(resolved, base.join("opt/real/app"));

        // Aya single-slash path resolves identically inside root.
        let resolved_aya = resolve_path_in_root(root_str, "bin/app")
            .expect("resolve bin/app")
            .expect("found bin/app");
        assert_eq!(resolved_aya, base.join("opt/real/app"));

        // Symlink loop fails closed with an error.
        assert!(resolve_path_in_root(root_str, "/loop_a").is_err());

        // Missing file returns Ok(None).
        assert_eq!(
            resolve_path_in_root(root_str, "/bin/missing").expect("missing"),
            None
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn swcount_active_rejects_uprobe_objects() {
        let insns = vec![BpfInsn {
            code: BPF_JMP | BPF_EXIT,
            regs: 0,
            off: 0,
            imm: 0,
        }];
        let elf = build_synthetic_elf(
            &[(
                "uprobe//usr/bin/app:foo",
                SHT_PROGBITS,
                SHF_EXECINSTR,
                0,
                0,
                encode_insns(&insns),
            )],
            &[],
        );
        let mut b = SyntheticBtfBuilder::new();
        b.add_int("u32", 4, false);
        let btf_bytes = b.finish();
        let btf = Btf::parse(&btf_bytes).expect("parse btf");
        let mut guards = EbpfAttachments::default();
        let mut attached = 0usize;
        let mut skipped = Vec::new();
        let err = load_object(
            "swcount-test",
            &[],
            &elf,
            &btf,
            "/",
            true,
            &mut guards,
            &mut attached,
            &mut skipped,
        )
        .expect_err("swcount_active must reject uprobes");
        assert!(err.contains("swcount"), "unexpected error: {err}");
    }

    #[test]
    fn uprobe_glob_matcher_and_resolution_dedup_bound_and_fail_closed() {
        assert!(!is_uprobe_glob("go.etcd.io/etcd/server/v3/wal.(*WAL).Save"));
        assert!(!is_uprobe_glob("pkg.(*Δ).Read"));
        assert!(!is_uprobe_glob("0x1000"));
        assert!(is_uprobe_glob("sqlite3Pager*"));
        assert!(is_uprobe_glob("*.(*EtcdServer).*"));
        assert!(is_uprobe_glob("pkg.(*Δ).*"));
        assert!(is_uprobe_glob("uprobe_stage_?"));

        assert!(uprobe_glob_match("sqlite3Pager*", "sqlite3PagerCommitPhaseOne"));
        assert!(!uprobe_glob_match("sqlite3Pager*", "my_sqlite3PagerCommit"));
        assert!(uprobe_glob_match("pkg.(*Δ).*", "pkg.(*Δ).Read"));
        assert!(!uprobe_glob_match("pkg.(*Δ).*", "pkg.(Δ).Read"));
        assert!(uprobe_glob_match(
            "*.(*EtcdServer).*",
            "go.etcd.io/etcd/server/v3/etcdserver.(*EtcdServer).applyEntryNormal"
        ));
        assert!(!uprobe_glob_match(
            "*.(*EtcdServer).*",
            "go.etcd.io/etcd/server/v3/etcdserver.(EtcdServer).applyEntryNormal"
        ));
        assert!(uprobe_glob_match(
            "*.(*Etcd*).*",
            "go.etcd.io/etcd/server/v3/etcdserver.(*EtcdServer).Save"
        ));
        assert!(uprobe_glob_match("uprobe_stage_?", "uprobe_stage_1"));
        assert!(!uprobe_glob_match("uprobe_stage_?", "uprobe_stage_10"));

        // Build a synthetic ELF64 ET_DYN with `.symtab` containing duplicate
        // offset aliases (`z_alias` and `a_primary` at the same offset) plus
        // multiple symbols to verify deterministic dedup, sorting, zero-match
        // fail-closed, and over-cap fail-closed.
        let build_sym_elf = |syms: &[(&str, u64)]| -> Vec<u8> {
            let mut strtab = vec![0u8];
            let mut symtab = vec![0u8; 24]; // STN_UNDEF
            for &(name, vaddr) in syms {
                let noff = strtab.len() as u32;
                strtab.extend_from_slice(name.as_bytes());
                strtab.push(0);
                let mut ent = [0u8; 24];
                ent[0..4].copy_from_slice(&noff.to_le_bytes());
                ent[4] = (1 << 4) | STT_FUNC;
                ent[6..8].copy_from_slice(&1u16.to_le_bytes());
                ent[8..16].copy_from_slice(&vaddr.to_le_bytes());
                symtab.extend_from_slice(&ent);
            }
            let mut shstrtab = vec![0u8];
            let add_sh = |tbl: &mut Vec<u8>, s: &str| -> u32 {
                let off = tbl.len() as u32;
                tbl.extend_from_slice(s.as_bytes());
                tbl.push(0);
                off
            };
            let s_text = add_sh(&mut shstrtab, ".text");
            let s_sym = add_sh(&mut shstrtab, ".symtab");
            let s_str = add_sh(&mut shstrtab, ".strtab");
            let s_shstr = add_sh(&mut shstrtab, ".shstrtab");

            let phoff = 64u64;
            let text_foff = 0x1000usize;
            let text_vaddr = 0x1000u64;
            let text_len = 0x2000usize;
            let sym_foff = text_foff + text_len;
            let str_foff = sym_foff + symtab.len();
            let shstr_foff = str_foff + strtab.len();
            let shoff = (shstr_foff + shstrtab.len() + 7) & !7;
            let mut img = vec![0u8; shoff + 5 * 64];

            // Single PF_X PT_LOAD covering .text.
            let p = phoff as usize;
            img[p..p + 4].copy_from_slice(&PT_LOAD.to_le_bytes());
            img[p + 4..p + 8].copy_from_slice(&PF_X.to_le_bytes());
            img[p + 8..p + 16].copy_from_slice(&(text_foff as u64).to_le_bytes());
            img[p + 16..p + 24].copy_from_slice(&text_vaddr.to_le_bytes());
            img[p + 32..p + 40].copy_from_slice(&(text_len as u64).to_le_bytes());
            img[p + 40..p + 48].copy_from_slice(&(text_len as u64).to_le_bytes());

            img[sym_foff..sym_foff + symtab.len()].copy_from_slice(&symtab);
            img[str_foff..str_foff + strtab.len()].copy_from_slice(&strtab);
            img[shstr_foff..shstr_foff + shstrtab.len()].copy_from_slice(&shstrtab);

            let write_sh = |buf: &mut [u8],
                            idx: usize,
                            name: u32,
                            ty: u32,
                            addr: u64,
                            off: u64,
                            sz: u64,
                            link: u32,
                            ent: u64| {
                let b = shoff + idx * 64;
                buf[b..b + 4].copy_from_slice(&name.to_le_bytes());
                buf[b + 4..b + 8].copy_from_slice(&ty.to_le_bytes());
                buf[b + 16..b + 24].copy_from_slice(&addr.to_le_bytes());
                buf[b + 24..b + 32].copy_from_slice(&off.to_le_bytes());
                buf[b + 32..b + 40].copy_from_slice(&sz.to_le_bytes());
                buf[b + 40..b + 44].copy_from_slice(&link.to_le_bytes());
                buf[b + 56..b + 64].copy_from_slice(&ent.to_le_bytes());
            };
            write_sh(&mut img, 1, s_text, SHT_PROGBITS, text_vaddr, text_foff as u64, text_len as u64, 0, 0);
            write_sh(&mut img, 2, s_sym, SHT_SYMTAB, 0, sym_foff as u64, symtab.len() as u64, 3, 24);
            write_sh(&mut img, 3, s_str, SHT_STRTAB, 0, str_foff as u64, strtab.len() as u64, 0, 0);
            write_sh(&mut img, 4, s_shstr, SHT_STRTAB, 0, shstr_foff as u64, shstrtab.len() as u64, 0, 0);

            img[0..4].copy_from_slice(&ELF_MAGIC);
            img[4] = ELFCLASS64;
            img[5] = ELFDATA2LSB;
            img[16..18].copy_from_slice(&ET_DYN.to_le_bytes());
            img[32..40].copy_from_slice(&phoff.to_le_bytes());
            img[40..48].copy_from_slice(&(shoff as u64).to_le_bytes());
            img[54..56].copy_from_slice(&56u16.to_le_bytes());
            img[56..58].copy_from_slice(&1u16.to_le_bytes());
            img[58..60].copy_from_slice(&64u16.to_le_bytes());
            img[60..62].copy_from_slice(&5u16.to_le_bytes());
            img[62..64].copy_from_slice(&4u16.to_le_bytes());
            img
        };

        let tmp = std::env::temp_dir().join(format!("falsim-glob-elf-{}", std::process::id()));
        let img = build_sym_elf(&[
            ("sqlite3PagerWrite", 0x1040),
            ("sqlite3PagerBegin", 0x1010),
            ("sqlite3PagerBegin_alias", 0x1010), // duplicate offset -> dedup keeps smaller name
            ("other_func", 0x1080),
        ]);
        fs::write(&tmp, &img).expect("write glob elf");

        let (_, matched) = open_and_resolve_uprobes(&tmp, "sqlite3Pager*")
            .expect("resolve glob")
            .expect("matched");
        assert_eq!(
            matched,
            vec![
                ResolvedUprobe {
                    name: "sqlite3PagerBegin".into(),
                    offset: 0x1010,
                },
                ResolvedUprobe {
                    name: "sqlite3PagerWrite".into(),
                    offset: 0x1040,
                },
            ]
        );

        // Zero-match glob must fail closed.
        let err = open_and_resolve_uprobes(&tmp, "nonexistent_*")
            .expect_err("zero-match glob must fail closed");
        assert!(err.contains("matched 0 symbols"), "unexpected error: {err}");

        // Over-cap glob (> MAX_UPROBE_GLOB_MATCHES) must fail closed.
        let many_names: Vec<String> = (0..=MAX_UPROBE_GLOB_MATCHES)
            .map(|i| format!("bulk_fn_{i:03}"))
            .collect();
        let many_refs: Vec<(&str, u64)> = many_names
            .iter()
            .enumerate()
            .map(|(i, s)| (s.as_str(), 0x1000 + (i as u64) * 16))
            .collect();
        fs::write(&tmp, build_sym_elf(&many_refs)).expect("write over-cap elf");
        let err = open_and_resolve_uprobes(&tmp, "bulk_fn_*")
            .expect_err("over-cap glob must fail closed");
        assert!(
            err.contains("matched more than"),
            "unexpected over-cap error: {err}"
        );

        // Oversized retained symbol names must fail closed before exhausting PID 1 memory.
        let huge_sym = format!("big_{}", "a".repeat(MAX_UPROBE_GLOB_SINGLE_NAME_BYTES + 1));
        fs::write(&tmp, build_sym_elf(&[(huge_sym.as_str(), 0x1000)])).expect("write huge sym");
        let err = open_and_resolve_uprobes(&tmp, "big_*")
            .expect_err("oversized single symbol name must fail closed");
        assert!(
            err.contains("oversized symbol"),
            "unexpected oversized symbol error: {err}"
        );

        // Aggregate retained name bytes (> MAX_UPROBE_GLOB_NAME_BYTES) must fail closed
        // even when the distinct-offset count is below MAX_UPROBE_GLOB_MATCHES.
        let agg_names: Vec<String> = (0..20)
            .map(|i| format!("agg_{i:02}_{}", "x".repeat(3500)))
            .collect();
        let agg_refs: Vec<(&str, u64)> = agg_names
            .iter()
            .enumerate()
            .map(|(i, s)| (s.as_str(), 0x1000 + (i as u64) * 16))
            .collect();
        fs::write(&tmp, build_sym_elf(&agg_refs)).expect("write aggregate cap elf");
        let err = open_and_resolve_uprobes(&tmp, "agg_*")
            .expect_err("aggregate retained name bytes over cap must fail closed");
        assert!(
            err.contains("retained symbol names exceed"),
            "unexpected aggregate cap error: {err}"
        );

        let _ = fs::remove_file(&tmp);
    }
}
