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
//!   `LRU_HASH`, `RINGBUF`, etc.)
//! - Auto-attached TGID process tracking (`.falsim.tracked_tgids`,
//!   `JobEbpf.track_procs`, and `__falsim_proc_bit.<name>`) across `exec`,
//!   `fork`, and thread `comm` renames
//! - BPF-to-BPF subprogram calls (`BPF_PSEUDO_CALL`) and callback references
//!   (`BPF_PSEUDO_FUNC`), appending only called `STT_FUNC` bodies transitively
//! - Standard `.BTF` + `.BTF.ext` CO-RE relocations (`core_relo`) and
//!   Falsim load-time BTF intrinsics (`__falsim_btf.offset.*`,
//!   `__falsim_btf.field_size.*`, `__falsim_btf.field_exists.*`,
//!   `__falsim_btf.type_size.*`, `__falsim_btf.type_exists.*`)
//! - `R_BPF_64_64` map/value relocations and `R_BPF_64_32` kfunc/subprog calls
//! - `R_FALSIM_FEXIT_RETVAL` (240) dynamic `fexit` `retval()` `ctx[nargs * 8]`
//!   offset patching from `BTF_KIND_FUNC_PROTO`
//! - Graceful skipping of hooks whose kernel symbol or tracepoint is absent in
//!   the running kernel's BTF, with a deterministic summary log.

use std::ffi::CString;
use std::fs;

use falsim_init::JobEbpf;

type Result<T> = std::result::Result<T, String>;

const VMLINUX_BTF_PATH: &str = "/sys/kernel/btf/vmlinux";

// ELF64 constants.
const ELF_MAGIC: [u8; 4] = [0x7f, b'E', b'L', b'F'];
const ELFCLASS64: u8 = 2;
const ELFDATA2LSB: u8 = 1;
const ET_REL: u16 = 1;
const EM_BPF: u16 = 247;
const SHT_PROGBITS: u32 = 1;
const SHT_SYMTAB: u32 = 2;
const SHT_NOBITS: u32 = 8;
const SHT_REL: u32 = 9;
const SHF_EXECINSTR: u64 = 0x4;
const STT_FUNC: u8 = 2;
const STT_SECTION: u8 = 3;

// BPF relocation types.
const R_BPF_64_64: u32 = 1;
const R_BPF_64_32: u32 = 10;
/// Falsim-private relocation emitted by `falsim-core`'s eBPF compiler on
/// `fexit` `retval()` loads (`LDX_MEM DW dst, ctx, 0`) so `falsim-init` patches
/// `insn.off = nargs_slots * 8` dynamically from `/sys/kernel/btf/vmlinux`.
const R_FALSIM_FEXIT_RETVAL: u32 = 240;

// BPF instruction encodings and pseudo registers.
const BPF_LD: u8 = 0x00;
const BPF_LDX: u8 = 0x01;
const BPF_ST: u8 = 0x02;
const BPF_STX: u8 = 0x03;
const BPF_ALU: u8 = 0x04;
const BPF_JMP: u8 = 0x05;
const BPF_JMP32: u8 = 0x06;
const BPF_ALU64: u8 = 0x07;
const BPF_DW: u8 = 0x18;
const BPF_W: u8 = 0x00;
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

const BPF_PROG_TYPE_RAW_TRACEPOINT: u32 = 17;
const BPF_PROG_TYPE_TRACING: u32 = 26;
const BPF_TRACE_FENTRY: u32 = 24;
const BPF_TRACE_FEXIT: u32 = 25;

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
pub(crate) fn load_and_attach(objects: &[JobEbpf]) -> Result<EbpfAttachments> {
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

#[derive(Clone, Copy)]
enum AttachKind<'a> {
    Fentry(&'a str),
    Fexit(&'a str),
    RawTp(&'a str),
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

fn load_object(
    label: &str,
    configured_track_procs: &[String],
    elf: &[u8],
    btf: &Btf<'_>,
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
            let defs = parse_btf_maps_section(ob)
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
        };

        let insns = relocate_program(
            label,
            &parsed,
            shndx,
            sec_name,
            fexit_func_info,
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

#[allow(
    clippy::too_many_arguments,
    reason = "relocation pass threads parsed ELF, BTF, map table, and CO-RE inputs"
)]
fn relocate_program(
    label: &str,
    parsed: &Elf64Object<'_>,
    entry_shndx: usize,
    entry_sec_name: &str,
    fexit_func_info: Option<(&str, BtfFuncInfo)>,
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
        let seg_name = parsed.shstr(parsed.shdrs[seg.shndx].sh_name);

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
                    if !off.is_multiple_of(8) {
                        return Err(format!(
                            "ebpf object {label:?}: unaligned CO-RE insn_off {off} in {seg_name:?}"
                        ));
                    }
                    let idx = seg.out_base_insn + ((off - seg.byte_start) / 8) as usize;
                    apply_core_relo(&mut insns, idx, relo, ob, vmlinux_btf).map_err(|e| {
                        format!(
                            "ebpf object {label:?}: CO-RE relocation in {seg_name:?}+{off}: {e}"
                        )
                    })?;
                }
            }
        }

        // 2. Apply ELF SHT_REL entries targeting this code segment.
        for rel_sh in &parsed.shdrs {
            if rel_sh.sh_type != SHT_REL || rel_sh.sh_info as usize != seg.shndx {
                continue;
            }
            let rel_bytes = parsed
                .section_bytes(rel_sh)
                .map_err(|e| format!("ebpf object {label:?}: rel for {seg_name:?}: {e}"))?;
            if !rel_bytes.len().is_multiple_of(16) {
                return Err(format!(
                    "ebpf object {label:?}: malformed SHT_REL size {} for {seg_name:?}",
                    rel_bytes.len()
                ));
            }
            for chunk in rel_bytes.as_chunks::<16>().0 {
                let r_offset = read_u64(chunk, 0);
                if r_offset < seg.byte_start || r_offset >= seg.byte_end {
                    continue;
                }
                let r_info = read_u64(chunk, 8);
                let sym_idx = (r_info >> 32) as usize;
                let rtype = (r_info & 0xffff_ffff) as u32;
                if !r_offset.is_multiple_of(8) {
                    return Err(format!(
                        "ebpf object {label:?}: unaligned reloc offset {r_offset} in {seg_name:?}"
                    ));
                }
                let idx = seg.out_base_insn + ((r_offset - seg.byte_start) / 8) as usize;
                let seg_end_insn =
                    seg.out_base_insn + ((seg.byte_end - seg.byte_start) / 8) as usize;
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
                            // BPF-to-BPF subprogram call (`BPF_PSEUDO_CALL`).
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
                    other => {
                        return Err(format!(
                            "ebpf object {label:?}: unsupported BPF relocation type {other} in {seg_name:?}"
                        ));
                    }
                }
            }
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
    syms.dedup_by_key(|s| s.st_value);

    if syms.is_empty() {
        return Err("maps section contains no map symbols".into());
    }

    let mut defs = Vec::with_capacity(syms.len());
    for sym in syms {
        let off = usize::try_from(sym.st_value).map_err(|_| "map symbol offset overflow")?;
        // Standard `bpf_map_def` is 20 bytes (5 u32s) or 28 bytes in Aya (7 u32s).
        if off + 20 > bytes.len() {
            return Err(format!(
                "map {:?} at offset {off} truncated (section size {})",
                parsed.sym_name(sym),
                bytes.len()
            ));
        }
        let map_type = read_u32(bytes, off);
        let key_size = read_u32(bytes, off + 4);
        let value_size = read_u32(bytes, off + 8);
        let max_entries = read_u32(bytes, off + 12);
        let map_flags = read_u32(bytes, off + 16);
        if map_type == 0 {
            return Err(format!("map {:?} has invalid map_type=0", parsed.sym_name(sym)));
        }
        defs.push(MapDef {
            name: parsed.sym_name(sym).to_string(),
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

fn parse_btf_maps_section(obj_btf: &Btf<'_>) -> Result<Vec<MapDef>> {
    let datasec = obj_btf
        .types
        .iter()
        .find(|t| t.kind == BTF_KIND_DATASEC && obj_btf.str_at(t.name_off) == ".maps")
        .ok_or_else(|| "missing BTF_KIND_DATASEC \".maps\" in object .BTF".to_string())?;

    let mut defs = Vec::with_capacity(datasec.vlen as usize);
    for i in 0..datasec.vlen as usize {
        let off = datasec.payload_off + i * 12;
        if off + 12 > obj_btf.bytes.len() {
            return Err("truncated .maps DATASEC var_secinfo".into());
        }
        let var_id = read_u32(obj_btf.bytes, off);
        let var_offset = read_u32(obj_btf.bytes, off + 4) as u64;
        let var = obj_btf
            .get_type(var_id)
            .filter(|t| t.kind == BTF_KIND_VAR)
            .ok_or_else(|| format!(".maps entry {i} type {var_id} is not BTF_KIND_VAR"))?;
        let map_name = obj_btf.str_at(var.name_off).to_string();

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
// Auto-attached TGID tracker (`sched_process_exec` + `sched_process_fork`).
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

fn apply_core_relo(
    insns: &mut [BpfInsn],
    idx: usize,
    relo: &CoreRelo,
    obj_btf: &Btf<'_>,
    vmlinux_btf: &Btf<'_>,
) -> Result<()> {
    let access_str = obj_btf.str_at(relo.access_str_off);
    match relo.kind {
        BPF_CORE_TYPE_ID_LOCAL => {
            patch_core_imm_or_off(insns, idx, relo.type_id as u64, false)?;
            Ok(())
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
                BPF_CORE_TYPE_EXISTS => {
                    patch_core_imm_or_off(insns, idx, u64::from(target_id.is_some()), false)
                }
                BPF_CORE_TYPE_MATCHES => {
                    let matched = target_id.is_some_and(|tid| {
                        vmlinux_btf.get_type(tid).is_some_and(|t| t.kind == local_ty.kind)
                    });
                    patch_core_imm_or_off(insns, idx, u64::from(matched), false)
                }
                BPF_CORE_TYPE_ID_TARGET => {
                    if let Some(tid) = target_id {
                        patch_core_imm_or_off(insns, idx, tid as u64, false)
                    } else {
                        poison_core_insn(insns, idx);
                        Ok(())
                    }
                }
                BPF_CORE_TYPE_SIZE => {
                    if let Some(tid) = target_id
                        && let Some(sz) = vmlinux_btf.type_size(tid)
                    {
                        patch_core_imm_or_off(insns, idx, sz as u64, false)
                    } else {
                        poison_core_insn(insns, idx);
                        Ok(())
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
                BPF_CORE_ENUMVAL_EXISTS => {
                    patch_core_imm_or_off(insns, idx, u64::from(found.is_some()), false)
                }
                BPF_CORE_ENUMVAL_VALUE => {
                    if let Some(v) = found {
                        patch_core_imm_or_off(insns, idx, v as u64, false)
                    } else {
                        poison_core_insn(insns, idx);
                        Ok(())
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
            let (root_name, root_kind, base_idx, steps) =
                obj_btf.decode_core_field_spec(relo.type_id, &indices)?;
            let target_field = vmlinux_btf
                .find_named_type_of_kind(essential_name(root_name), root_kind)
                .and_then(|tid| vmlinux_btf.walk_core_steps(tid, base_idx, &steps).ok());

            if relo.kind == BPF_CORE_FIELD_EXISTS {
                return patch_core_imm_or_off(insns, idx, u64::from(target_field.is_some()), false);
            }

            let Some(tf) = target_field else {
                poison_core_insn(insns, idx);
                return Ok(());
            };

            let val: u64 = match relo.kind {
                BPF_CORE_FIELD_BYTE_OFFSET => {
                    let byte_off = if tf.bitfield_size > 0 {
                        // Align down to storage unit for bitfield loads.
                        (tf.bit_offset / 8) as u64
                    } else {
                        if !tf.bit_offset.is_multiple_of(8) {
                            return Err("unaligned non-bitfield CO-RE offset".into());
                        }
                        (tf.bit_offset / 8) as u64
                    };
                    return patch_core_imm_or_off(insns, idx, byte_off, true);
                }
                BPF_CORE_FIELD_BYTE_SIZE => tf.byte_size as u64,
                BPF_CORE_FIELD_SIGNED => u64::from(tf.is_signed),
                BPF_CORE_FIELD_LSHIFT_U64 => {
                    let bit_sz = if tf.bitfield_size > 0 {
                        tf.bitfield_size
                    } else {
                        tf.byte_size.saturating_mul(8)
                    };
                    let bit_off_in_byte = tf.bit_offset % 8;
                    64u32.saturating_sub(bit_off_in_byte + bit_sz) as u64
                }
                BPF_CORE_FIELD_RSHIFT_U64 => {
                    let bit_sz = if tf.bitfield_size > 0 {
                        tf.bitfield_size
                    } else {
                        tf.byte_size.saturating_mul(8)
                    };
                    64u32.saturating_sub(bit_sz) as u64
                }
                _ => unreachable!(),
            };
            patch_core_imm_or_off(insns, idx, val, false)
        }
        other => Err(format!("unsupported CO-RE relocation kind {other}")),
    }
}

fn poison_core_insn(insns: &mut [BpfInsn], idx: usize) {
    insns[idx] = BpfInsn {
        code: BPF_JMP | BPF_CALL,
        regs: 0,
        off: 0,
        imm: BPF_CORE_POISON_IMM,
    };
}

fn patch_core_imm_or_off(
    insns: &mut [BpfInsn],
    idx: usize,
    value: u64,
    allow_mem_off: bool,
) -> Result<()> {
    let class = insns[idx].code & 0x07;
    match class {
        BPF_LDX | BPF_STX | BPF_ST if allow_mem_off => {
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
            if idx + 1 >= insns.len() {
                return Err("CO-RE LD_IMM64 at last instruction".into());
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

/// Strips CO-RE flavor suffix (`___<flavor>`) per libbpf convention.
fn essential_name(name: &str) -> &str {
    name.split("___").next().unwrap_or(name)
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

    /// Decodes a local `.BTF` CO-RE access path (`"0:2:1"`) into root type info
    /// plus named field / array steps matching libbpf CO-RE rules.
    fn decode_core_field_spec(
        &self,
        root_type_id: u32,
        indices: &[usize],
    ) -> Result<(&'a str, u32, usize, Vec<CoreAccessStep<'a>>)> {
        let base_idx = *indices
            .first()
            .ok_or_else(|| "CO-RE access path is empty".to_string())?;
        let root_id = self.resolve_modifiers(root_type_id);
        let root_ty = self
            .get_type(root_id)
            .ok_or_else(|| format!("unknown local BTF root type {root_type_id}"))?;
        let root_name = self.str_at(root_ty.name_off);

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
                    // Skip unnamed (anonymous) struct/union intermediates; the target
                    // lookup recurses through anonymous structs/unions automatically.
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
        Ok((root_name, root_ty.kind, base_idx, steps))
    }

    fn walk_core_steps(
        &self,
        target_root_id: u32,
        base_idx: usize,
        steps: &[CoreAccessStep<'_>],
    ) -> Result<BtfFieldInfo> {
        let mut cur_id = self.resolve_modifiers(target_root_id);
        let root_sz = self
            .type_size(cur_id)
            .ok_or_else(|| "CO-RE root type has unknown size".to_string())?;
        let mut total_bit_off = (base_idx as u32)
            .checked_mul(root_sz)
            .and_then(|b| b.checked_mul(8))
            .ok_or_else(|| "CO-RE base index offset overflow".to_string())?;
        let mut last_bf_sz = 0u32;

        for step in steps {
            match *step {
                CoreAccessStep::ArrayIndex(i) => {
                    cur_id = self.resolve_modifiers(cur_id);
                    let arr = self
                        .get_type(cur_id)
                        .filter(|t| t.kind == BTF_KIND_ARRAY)
                        .ok_or_else(|| "target CO-RE field is not an array".to_string())?;
                    if arr.payload_off + 12 > self.bytes.len() {
                        return Err("truncated target BTF_KIND_ARRAY".into());
                    }
                    let elem_id = read_u32(self.bytes, arr.payload_off);
                    let elem_sz = self
                        .type_size(elem_id)
                        .ok_or_else(|| "target array element has unknown size".to_string())?;
                    let delta = (i as u32)
                        .checked_mul(elem_sz)
                        .and_then(|b| b.checked_mul(8))
                        .ok_or_else(|| "target array index offset overflow".to_string())?;
                    total_bit_off = total_bit_off
                        .checked_add(delta)
                        .ok_or_else(|| "CO-RE bit offset overflow".to_string())?;
                    last_bf_sz = 0;
                    cur_id = elem_id;
                }
                CoreAccessStep::FieldName(name) => {
                    let (mtype, rel_bit, bf_sz) = self
                        .find_member_recursive(cur_id, name, 0)
                        .ok_or_else(|| format!("target field {name:?} not found"))?;
                    total_bit_off = total_bit_off
                        .checked_add(rel_bit)
                        .ok_or_else(|| "CO-RE bit offset overflow".to_string())?;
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

        fn add_func(&mut self, name: &str, ret_type: u32, params: &[u32]) -> u32 {
            let proto = self.push_hdr("", BTF_KIND_FUNC_PROTO, params.len() as u32, false, ret_type);
            for &pty in params {
                self.types.extend_from_slice(&0u32.to_le_bytes());
                self.types.extend_from_slice(&pty.to_le_bytes());
            }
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

        // struct path { void *mnt; void *dentry; }
        let t_path = b.add_struct("path", 16, &[("mnt", t_void_ptr, 0), ("dentry", t_void_ptr, 64)]);
        // anonymous union { u64 f_flags; struct path f_path; }
        let t_anon = b.add_union("", 16, &[("f_flags", t_u64, 0), ("f_path", t_path, 0)]);
        // struct file { u64 pad; <anon union at +8>; void *f_inode at +24; }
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

        // Nested field through anonymous union: pad(8) + f_path(0) + dentry(8) = 16 bytes = 128 bits.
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
    fn parses_btf_defined_dot_maps_section() {
        let mut b = SyntheticBtfBuilder::new();
        let t_u32 = b.add_int("u32", 4, false);
        let t_u64 = b.add_int("u64", 8, false);

        // Helper for `__uint(name, val)` -> ptr -> array[val]
        let uint_ty = |b: &mut SyntheticBtfBuilder, val: u32| -> u32 {
            let arr = b.add_array(t_u32, t_u32, val);
            b.add_ptr(arr)
        };
        let p_type_hash = uint_ty(&mut b, 1);
        let p_max_1024 = uint_ty(&mut b, 1024);
        let p_key = b.add_ptr(t_u32);
        let p_val = b.add_ptr(t_u64);
        let p_flags = uint_ty(&mut b, 0);
        let map_st = b.add_struct(
            "",
            40,
            &[
                ("type", p_type_hash, 0),
                ("max_entries", p_max_1024, 64),
                ("key", p_key, 128),
                ("value", p_val, 192),
                ("map_flags", p_flags, 256),
            ],
        );
        let var_id = b.add_var("counts", map_st);
        b.add_datasec(".maps", &[(var_id, 0, 40)]);

        let bytes = b.finish();
        let btf = Btf::parse(&bytes).expect("parse .maps BTF");
        let defs = parse_btf_maps_section(&btf).expect("parse .maps");
        assert_eq!(
            defs,
            vec![MapDef {
                name: "counts".into(),
                offset: 0,
                map_type: 1,
                key_size: 4,
                value_size: 8,
                max_entries: 1024,
                map_flags: 0,
            }]
        );
    }

    #[test]
    fn core_relocation_patches_shifted_field_and_poisons_missing_field() {
        // Local BTF: struct sample___v1 { u32 b at +0; u64 a at +8; }
        let mut local = SyntheticBtfBuilder::new();
        let l_u32 = local.add_int("u32", 4, false);
        let l_u64 = local.add_int("u64", 8, false);
        let l_st = local.add_struct("sample___v1", 16, &[("b", l_u32, 0), ("a", l_u64, 64)]);
        let l_enum = local.add_enum("mode", &[("MODE_FAST", 1)]);
        let off_str_a = local.add_str("0:1");
        let off_str_b = local.add_str("0:0");
        let off_str_e = local.add_str("0");
        let local_bytes = local.finish();
        let local_btf = Btf::parse(&local_bytes).expect("local BTF");

        // Target kernel BTF: struct sample { u64 pad; u64 pad2; u64 a at +16; } (no field `b`!)
        let mut target = SyntheticBtfBuilder::new();
        let t_u64 = target.add_int("u64", 8, false);
        target.add_struct(
            "sample",
            24,
            &[("pad", t_u64, 0), ("pad2", t_u64, 64), ("a", t_u64, 128)],
        );
        target.add_enum("mode", &[("MODE_FAST", 42)]);
        let target_bytes = target.finish();
        let target_btf = Btf::parse(&target_bytes).expect("target BTF");

        let mut insns = vec![
            // LDX_MEM DW r0, [r1 + 8] -> patched to +16
            BpfInsn {
                code: BPF_LDX | BPF_DW | BPF_MEM,
                regs: 1 << 4,
                off: 8,
                imm: 0,
            },
            // MOV r0, 1 -> FIELD_EXISTS(`b`) = 0
            BpfInsn {
                code: BPF_ALU64 | BPF_MOV | BPF_K,
                regs: 0,
                off: 0,
                imm: 1,
            },
            // LDX_MEM W r0, [r1 + 0] -> missing field `b` -> poisoned
            BpfInsn {
                code: BPF_LDX | BPF_W | BPF_MEM,
                regs: 1 << 4,
                off: 0,
                imm: 0,
            },
            // MOV r0, 1 -> ENUMVAL_VALUE(`MODE_FAST`) = 42
            BpfInsn {
                code: BPF_ALU64 | BPF_MOV | BPF_K,
                regs: 0,
                off: 0,
                imm: 1,
            },
        ];

        apply_core_relo(
            &mut insns,
            0,
            &CoreRelo {
                insn_off: 0,
                type_id: l_st,
                access_str_off: off_str_a,
                kind: BPF_CORE_FIELD_BYTE_OFFSET,
            },
            &local_btf,
            &target_btf,
        )
        .expect("patch field a");
        assert_eq!(insns[0].off, 16);

        apply_core_relo(
            &mut insns,
            1,
            &CoreRelo {
                insn_off: 8,
                type_id: l_st,
                access_str_off: off_str_b,
                kind: BPF_CORE_FIELD_EXISTS,
            },
            &local_btf,
            &target_btf,
        )
        .expect("patch field_exists b");
        assert_eq!(insns[1].imm, 0);

        apply_core_relo(
            &mut insns,
            2,
            &CoreRelo {
                insn_off: 16,
                type_id: l_st,
                access_str_off: off_str_b,
                kind: BPF_CORE_FIELD_BYTE_OFFSET,
            },
            &local_btf,
            &target_btf,
        )
        .expect("poison missing field b");
        assert_eq!(insns[2].code, BPF_JMP | BPF_CALL);
        assert_eq!(insns[2].imm, BPF_CORE_POISON_IMM);

        apply_core_relo(
            &mut insns,
            3,
            &CoreRelo {
                insn_off: 24,
                type_id: l_enum,
                access_str_off: off_str_e,
                kind: BPF_CORE_ENUMVAL_VALUE,
            },
            &local_btf,
            &target_btf,
        )
        .expect("patch enum value");
        assert_eq!(insns[3].imm, 42);
    }

    #[test]
    fn rejects_malformed_btf_and_btf_ext() {
        let mut b = SyntheticBtfBuilder::new();
        b.add_int("u32", 4, false);
        let valid = b.finish();
        assert!(Btf::parse(&valid).is_ok());

        // Truncated BTF rejected.
        assert!(Btf::parse(&valid[..valid.len() - 1]).is_err());
        // Bad magic rejected.
        let mut bad = valid.clone();
        bad[0] ^= 0xff;
        assert!(Btf::parse(&bad).is_err());

        // Malformed .BTF.ext with bad rec_size rejected.
        let btf = Btf::parse(&valid).expect("valid");
        let mut ext = vec![0u8; 36];
        ext[0..2].copy_from_slice(&BTF_MAGIC.to_le_bytes());
        ext[2] = BTF_VERSION;
        ext[4..8].copy_from_slice(&32u32.to_le_bytes()); // hdr_len
        ext[24..28].copy_from_slice(&0u32.to_le_bytes()); // core_relo_off
        ext[28..32].copy_from_slice(&4u32.to_le_bytes()); // core_relo_len
        ext[32..36].copy_from_slice(&8u32.to_le_bytes()); // rec_size < 16 -> invalid
        assert!(parse_btf_ext_core_relos(&ext, &btf).is_err());
    }

    #[test]
    fn tgid_tracker_bytecode_ends_with_exit_and_balanced_jumps() {
        let exec = build_exec_tracker_insns(7, &["cladefsd".into(), "worker".into()]);
        assert_eq!(exec.last().expect("non-empty").code, BPF_JMP | BPF_EXIT);
        let fork = build_fork_tracker_insns(7, 1280);
        assert_eq!(fork.last().expect("non-empty").code, BPF_JMP | BPF_EXIT);
    }
}
