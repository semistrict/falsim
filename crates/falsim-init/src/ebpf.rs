//! Zero-dependency ELF64 + `/sys/kernel/btf/vmlinux` BTF + `SYS_bpf` loader
//! built directly into `falsim-init` (PID 1).
//!
//! Loads and attaches `fentry/<fn>`, `fexit/<fn>`, and `raw_tp/<tp>` programs
//! from ELF64 objects staged in the initramfs before the guest workload starts,
//! holding all BPF link, program, and map FDs open for the workload's lifetime.
//!
//! Supports:
//! - `.rodata*` frozen `BPF_F_RDONLY_PROG` array maps (`__str` kfunc params)
//! - `.data*` / `.bss*` writable array maps (shared counters and tracked TGIDs)
//! - `R_BPF_64_64` map-value relocations
//! - `R_BPF_64_32` kfunc BTF ID relocations against `/sys/kernel/btf/vmlinux`
//! - `R_FALSIM_FEXIT_RETVAL` (240) dynamic `fexit` `retval()` `ctx[nargs * 8]`
//!   offset patching from `BTF_KIND_FUNC_PROTO`
//! - Graceful skipping of hooks whose kernel symbol or tracepoint is absent in
//!   the running kernel's BTF (e.g., KVM hooks when `nested_kvm` is off or on
//!   ARM64), with a deterministic summary log.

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

// BPF relocation types.
const R_BPF_64_64: u32 = 1;
const R_BPF_64_32: u32 = 10;
/// Falsim-private relocation emitted by `falsim-core`'s eBPF compiler on
/// `fexit` `retval()` loads (`LDX_MEM DW dst, ctx, 0`) so `falsim-init` patches
/// `insn.off = nargs_slots * 8` dynamically from `/sys/kernel/btf/vmlinux`.
const R_FALSIM_FEXIT_RETVAL: u32 = 240;

// BPF instruction pseudo registers.
const BPF_PSEUDO_MAP_VALUE: u8 = 2;
const BPF_PSEUDO_KFUNC_CALL: u8 = 2;

// Linux UAPI BPF commands, types, and flags (64-bit little-endian).
const BPF_MAP_CREATE: libc::c_long = 0;
const BPF_MAP_UPDATE_ELEM: libc::c_long = 2;
const BPF_PROG_LOAD: libc::c_long = 5;
const BPF_RAW_TRACEPOINT_OPEN: libc::c_long = 17;
const BPF_MAP_FREEZE: libc::c_long = 22;

const BPF_MAP_TYPE_ARRAY: u32 = 2;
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
const BTF_KIND_ARRAY: u32 = 3;
const BTF_KIND_STRUCT: u32 = 4;
const BTF_KIND_UNION: u32 = 5;
const BTF_KIND_ENUM: u32 = 6;
const BTF_KIND_TYPEDEF: u32 = 8;
const BTF_KIND_VOLATILE: u32 = 9;
const BTF_KIND_CONST: u32 = 10;
const BTF_KIND_RESTRICT: u32 = 11;
const BTF_KIND_FUNC: u32 = 12;
const BTF_KIND_FUNC_PROTO: u32 = 13;
const BTF_KIND_VAR: u32 = 14;
const BTF_KIND_DATASEC: u32 = 15;
const BTF_KIND_DECL_TAG: u32 = 17;
const BTF_KIND_TYPE_TAG: u32 = 18;
const BTF_KIND_ENUM64: u32 = 19;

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
        format!("ebpf requested, but reading {VMLINUX_BTF_PATH} failed (needs CONFIG_DEBUG_INFO_BTF): {e}")
    })?;
    let btf = VmlinuxBtf::parse(&btf_bytes)?;

    let mut guards = EbpfAttachments::default();
    let mut attached_count = 0usize;
    let mut skipped_hooks: Vec<String> = Vec::new();

    for obj in objects {
        let elf = fs::read(&obj.path)
            .map_err(|e| format!("reading ebpf object {:?} ({}): {e}", obj.name, obj.path))?;
        load_object(
            &obj.name,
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

#[derive(Clone, Copy)]
struct SecMap {
    shndx: usize,
    fd: libc::c_int,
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

fn load_object(
    label: &str,
    elf: &[u8],
    btf: &VmlinuxBtf<'_>,
    guards: &mut EbpfAttachments,
    attached_count: &mut usize,
    skipped_hooks: &mut Vec<String>,
) -> Result<()> {
    let parsed = Elf64Object::parse(elf).map_err(|e| format!("ebpf object {label:?}: {e}"))?;

    // 1. Create BPF array maps for .rodata*, .data*, and .bss* sections.
    let mut maps: Vec<SecMap> = Vec::new();
    for (shndx, sh) in parsed.shdrs.iter().enumerate() {
        let sec_name = parsed.shstr(sh.sh_name);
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
        maps.push(SecMap { shndx, fd });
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

        let raw_code = parsed
            .section_bytes(sh)
            .map_err(|e| format!("ebpf object {label:?}: {sec_name:?}: {e}"))?;
        let mut insns = decode_insns(raw_code);
        let insn_cnt = insns.len();

        // Apply all SHT_REL sections targeting this program section.
        for rel_sh in &parsed.shdrs {
            if rel_sh.sh_type != SHT_REL || rel_sh.sh_info as usize != shndx {
                continue;
            }
            let rel_bytes = parsed
                .section_bytes(rel_sh)
                .map_err(|e| format!("ebpf object {label:?}: rel for {sec_name:?}: {e}"))?;
            if !rel_bytes.len().is_multiple_of(16) {
                return Err(format!(
                    "ebpf object {label:?}: malformed SHT_REL size {} for {sec_name:?}",
                    rel_bytes.len()
                ));
            }
            for chunk in rel_bytes.as_chunks::<16>().0 {
                let r_offset = read_u64(chunk, 0);
                let r_info = read_u64(chunk, 8);
                let sym_idx = (r_info >> 32) as usize;
                let rtype = (r_info & 0xffff_ffff) as u32;
                if !r_offset.is_multiple_of(8) {
                    return Err(format!(
                        "ebpf object {label:?}: unaligned reloc offset {r_offset} in {sec_name:?}"
                    ));
                }
                let idx = (r_offset / 8) as usize;
                if idx >= insn_cnt {
                    return Err(format!(
                        "ebpf object {label:?}: reloc insn index {idx} out of range ({insn_cnt}) in {sec_name:?}"
                    ));
                }

                match rtype {
                    R_BPF_64_64 => {
                        if idx + 1 >= insn_cnt {
                            return Err(format!(
                                "ebpf object {label:?}: R_BPF_64_64 at last instruction in {sec_name:?}"
                            ));
                        }
                        let sym = parsed.sym(sym_idx).ok_or_else(|| {
                            format!(
                                "ebpf object {label:?}: sym index {sym_idx} out of range in {sec_name:?}"
                            )
                        })?;
                        let map_fd = maps
                            .iter()
                            .find(|m| m.shndx == sym.st_shndx as usize)
                            .map(|m| m.fd)
                            .ok_or_else(|| {
                                let target_sec = parsed
                                    .shdrs
                                    .get(sym.st_shndx as usize)
                                    .map(|s| parsed.shstr(s.sh_name))
                                    .unwrap_or("<invalid>");
                                format!(
                                    "ebpf object {label:?}: missing BPF map for section {} ({target_sec:?}) referenced by {sec_name:?}",
                                    sym.st_shndx
                                )
                            })?;
                        let off = (insns[idx].imm as u32).wrapping_add(sym.st_value as u32);
                        insns[idx].set_src_reg(BPF_PSEUDO_MAP_VALUE);
                        insns[idx].imm = map_fd;
                        insns[idx + 1].imm = off as i32;
                    }
                    R_BPF_64_32 => {
                        let sym = parsed.sym(sym_idx).ok_or_else(|| {
                            format!(
                                "ebpf object {label:?}: sym index {sym_idx} out of range in {sec_name:?}"
                            )
                        })?;
                        let sname = parsed.sym_name(sym);
                        let kfunc = btf.find_func(sname).ok_or_else(|| {
                            format!(
                                "ebpf object {label:?}: kfunc {sname:?} not found in {VMLINUX_BTF_PATH} (needed by {sec_name:?})"
                            )
                        })?;
                        insns[idx].set_src_reg(BPF_PSEUDO_KFUNC_CALL);
                        insns[idx].imm = kfunc.btf_id as i32;
                        insns[idx].off = 0;
                    }
                    R_FALSIM_FEXIT_RETVAL => {
                        let Some((func_name, func_info)) = fexit_func_info else {
                            return Err(format!(
                                "ebpf object {label:?}: retval() relocation in non-fexit section {sec_name:?}"
                            ));
                        };
                        let retval_off = btf
                            .fexit_retval_offset(func_info)
                            .map_err(|e| format!("ebpf object {label:?}: fexit/{func_name}: {e}"))?;
                        insns[idx].off = retval_off;
                    }
                    other => {
                        return Err(format!(
                            "ebpf object {label:?}: unsupported BPF relocation type {other} in {sec_name:?}"
                        ));
                    }
                }
            }
        }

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

#[repr(C)]
#[derive(Clone, Copy, Debug)]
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
    sh_offset: u64,
    sh_size: u64,
    sh_link: u32,
    sh_info: u32,
}

struct Elf64Sym {
    st_name: u32,
    st_shndx: u16,
    st_value: u64,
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
                        st_shndx: read_u16(chunk, 6),
                        st_value: read_u64(chunk, 8),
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

    fn sym(&self, idx: usize) -> Option<&Elf64Sym> {
        self.syms.get(idx)
    }

    fn sym_name(&self, sym: &Elf64Sym) -> &'a str {
        cstr_at(self.strtab, sym.st_name as usize)
    }

    fn section_bytes(&self, sh: &Elf64Shdr) -> Result<&'a [u8]> {
        slice_section(self.bytes, sh)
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
// Minimal `/sys/kernel/btf/vmlinux` BTF parser with `fexit` proto inspection.
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug)]
struct BtfFuncInfo {
    btf_id: u32,
    proto_id: u32,
}

#[derive(Clone, Copy)]
struct BtfTypeEntry {
    name_off: u32,
    kind: u32,
    vlen: u32,
    size_or_type: u32,
    /// Offset of the type's trailing data (after its 12-byte `btf_type` header)
    /// within the BTF byte slice.
    payload_off: usize,
}

struct VmlinuxBtf<'a> {
    bytes: &'a [u8],
    strings: &'a [u8],
    /// 1-indexed BTF type table (`types[id - 1]` is BTF type `id`).
    types: Vec<BtfTypeEntry>,
}

impl<'a> VmlinuxBtf<'a> {
    fn parse(bytes: &'a [u8]) -> Result<Self> {
        if bytes.len() < 24 {
            return Err("truncated vmlinux BTF header".into());
        }
        let magic = read_u16(bytes, 0);
        let version = bytes[2];
        if magic != BTF_MAGIC || version != BTF_VERSION {
            return Err(format!(
                "invalid vmlinux BTF header magic={magic:#x} version={version}"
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
            return Err("vmlinux BTF sections exceed file size".into());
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
            let payload_off = pos + 12;
            let extra = btf_type_extra_size(kind, vlen);
            let next = payload_off
                .checked_add(extra)
                .ok_or_else(|| "BTF type payload overflow".to_string())?;
            if next > type_end {
                break;
            }
            types.push(BtfTypeEntry {
                name_off,
                kind,
                vlen,
                size_or_type,
                payload_off,
            });
            pos = next;
        }

        Ok(Self {
            bytes,
            strings,
            types,
        })
    }

    fn get_type(&self, id: u32) -> Option<BtfTypeEntry> {
        if id == 0 {
            return None;
        }
        self.types.get((id - 1) as usize).copied()
    }

    fn find_func(&self, name: &str) -> Option<BtfFuncInfo> {
        for (idx, t) in self.types.iter().enumerate() {
            if t.kind == BTF_KIND_FUNC && cstr_at(self.strings, t.name_off as usize) == name {
                return Some(BtfFuncInfo {
                    btf_id: (idx + 1) as u32,
                    proto_id: t.size_or_type,
                });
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

    fn build_synthetic_btf() -> Vec<u8> {
        let mut strings = Vec::new();
        let mut add_str = |s: &str| -> u32 {
            let off = strings.len() as u32;
            strings.extend_from_slice(s.as_bytes());
            strings.push(0);
            off
        };
        add_str("");
        let s_int = add_str("int");
        let s_pair = add_str("pair16");
        let s_fn2 = add_str("two_arg_fn");
        let s_fn4 = add_str("four_arg_fn");
        let s_fn_void = add_str("void_fn");
        let s_fn_struct = add_str("struct_arg_fn");

        let mut types = Vec::new();
        let push_type = |buf: &mut Vec<u8>, name_off: u32, kind: u32, vlen: u32, st: u32| {
            buf.extend_from_slice(&name_off.to_le_bytes());
            buf.extend_from_slice(&((kind << 24) | (vlen & 0xffff)).to_le_bytes());
            buf.extend_from_slice(&st.to_le_bytes());
        };

        // id 1: INT "int" (4 bytes)
        push_type(&mut types, s_int, BTF_KIND_INT, 0, 4);
        types.extend_from_slice(&0u32.to_le_bytes());

        // id 2: STRUCT "pair16" (16 bytes, 0 members for brevity)
        push_type(&mut types, s_pair, BTF_KIND_STRUCT, 0, 16);

        // id 3: FUNC_PROTO (int, 2 int params)
        push_type(&mut types, 0, BTF_KIND_FUNC_PROTO, 2, 1);
        for _ in 0..2 {
            types.extend_from_slice(&0u32.to_le_bytes());
            types.extend_from_slice(&1u32.to_le_bytes());
        }

        // id 4: FUNC "two_arg_fn" -> proto 3
        push_type(&mut types, s_fn2, BTF_KIND_FUNC, 0, 3);

        // id 5: FUNC_PROTO (int, 4 int params)
        push_type(&mut types, 0, BTF_KIND_FUNC_PROTO, 4, 1);
        for _ in 0..4 {
            types.extend_from_slice(&0u32.to_le_bytes());
            types.extend_from_slice(&1u32.to_le_bytes());
        }

        // id 6: FUNC "four_arg_fn" -> proto 5
        push_type(&mut types, s_fn4, BTF_KIND_FUNC, 0, 5);

        // id 7: FUNC_PROTO (void, 1 int param)
        push_type(&mut types, 0, BTF_KIND_FUNC_PROTO, 1, 0);
        types.extend_from_slice(&0u32.to_le_bytes());
        types.extend_from_slice(&1u32.to_le_bytes());

        // id 8: FUNC "void_fn" -> proto 7
        push_type(&mut types, s_fn_void, BTF_KIND_FUNC, 0, 7);

        // id 9: FUNC_PROTO (int, 16-byte struct + int => 2 + 1 = 3 slots)
        push_type(&mut types, 0, BTF_KIND_FUNC_PROTO, 2, 1);
        types.extend_from_slice(&0u32.to_le_bytes());
        types.extend_from_slice(&2u32.to_le_bytes());
        types.extend_from_slice(&0u32.to_le_bytes());
        types.extend_from_slice(&1u32.to_le_bytes());

        // id 10: FUNC "struct_arg_fn" -> proto 9
        push_type(&mut types, s_fn_struct, BTF_KIND_FUNC, 0, 9);

        let mut out = Vec::new();
        out.extend_from_slice(&BTF_MAGIC.to_le_bytes());
        out.push(BTF_VERSION);
        out.push(0); // flags
        out.extend_from_slice(&24u32.to_le_bytes()); // hdr_len
        out.extend_from_slice(&0u32.to_le_bytes()); // type_off
        out.extend_from_slice(&(types.len() as u32).to_le_bytes());
        out.extend_from_slice(&(types.len() as u32).to_le_bytes()); // str_off
        out.extend_from_slice(&(strings.len() as u32).to_le_bytes());
        out.extend_from_slice(&types);
        out.extend_from_slice(&strings);
        out
    }

    #[test]
    fn btf_resolves_fexit_retval_offsets_dynamically() {
        let bytes = build_synthetic_btf();
        let btf = VmlinuxBtf::parse(&bytes).expect("parse synthetic BTF");

        let f2 = btf.find_func("two_arg_fn").expect("two_arg_fn");
        assert_eq!(f2.btf_id, 4);
        assert_eq!(btf.fexit_retval_offset(f2).expect("2-arg retval"), 16);

        let f4 = btf.find_func("four_arg_fn").expect("four_arg_fn");
        assert_eq!(f4.btf_id, 6);
        assert_eq!(btf.fexit_retval_offset(f4).expect("4-arg retval"), 32);

        let fv = btf.find_func("void_fn").expect("void_fn");
        assert!(btf.fexit_retval_offset(fv).is_err());

        let fs = btf.find_func("struct_arg_fn").expect("struct_arg_fn");
        assert_eq!(btf.fexit_retval_offset(fs).expect("struct-arg retval"), 24);

        assert!(btf.find_func("missing_symbol").is_none());
    }
}
