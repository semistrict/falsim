//! Pure-Rust deterministic ELF64 relocatable BPF object (`.bpf.o`) serializer.
//!
//! Produces standard little-endian `ET_REL` `EM_BPF` ELF64 objects containing:
//! - `.rodata` (if non-empty, frozen read-only string pool)
//! - `.data` (if non-empty, zero-initialized writable counter & TGID map)
//! - `license` (`"GPL\0"`)
//! - `fentry/*`, `fexit/*`, and `raw_tp/*` executable program sections
//! - `.rel*` (`SHT_REL`) sections with `R_BPF_64_64`, `R_BPF_64_32`, and
//!   Falsim's `R_FALSIM_FEXIT_RETVAL` (240) relocations
//! - `.symtab`, `.strtab`, and `.shstrtab`

use std::collections::BTreeMap;

use super::codegen::{CompiledObject, CompiledReloc};

const ELFCLASS64: u8 = 2;
const ELFDATA2LSB: u8 = 1;
const EV_CURRENT: u8 = 1;
const ET_REL: u16 = 1;
const EM_BPF: u16 = 247;

const SHT_NULL: u32 = 0;
const SHT_PROGBITS: u32 = 1;
const SHT_SYMTAB: u32 = 2;
const SHT_STRTAB: u32 = 3;
const SHT_REL: u32 = 9;

const SHF_WRITE: u64 = 0x1;
const SHF_ALLOC: u64 = 0x2;
const SHF_EXECINSTR: u64 = 0x4;

const STB_LOCAL: u8 = 0;
const STB_GLOBAL: u8 = 1;
const STT_NOTYPE: u8 = 0;
const STT_FUNC: u8 = 2;
const STT_SECTION: u8 = 3;

const R_BPF_64_64: u32 = 1;
const R_BPF_64_32: u32 = 10;
const R_FALSIM_FEXIT_RETVAL: u32 = 240;
const R_FALSIM_UPROBE_SYM: u32 = 241;

const FEXIT_RETVAL_SYM: &str = "__falsim_fexit_retval";
const UPROBE_SYM_RELOC_SYM: &str = "__falsim_uprobe_sym";

struct StrTable {
    bytes: Vec<u8>,
    index: BTreeMap<String, u32>,
}

impl StrTable {
    fn new() -> Self {
        let mut index = BTreeMap::new();
        index.insert(String::new(), 0);
        Self {
            bytes: vec![0],
            index,
        }
    }

    fn add(&mut self, s: &str) -> u32 {
        if let Some(&off) = self.index.get(s) {
            return off;
        }
        let off = self.bytes.len() as u32;
        self.bytes.extend_from_slice(s.as_bytes());
        self.bytes.push(0);
        self.index.insert(s.to_string(), off);
        off
    }
}

struct Section {
    name_off: u32,
    sh_type: u32,
    sh_flags: u64,
    sh_link: u32,
    sh_info: u32,
    sh_addralign: u64,
    sh_entsize: u64,
    data: Vec<u8>,
}

struct Sym {
    name_off: u32,
    info: u8,
    shndx: u16,
    value: u64,
    size: u64,
}

impl Sym {
    fn write_to(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.name_off.to_le_bytes());
        out.push(self.info);
        out.push(0); // st_other
        out.extend_from_slice(&self.shndx.to_le_bytes());
        out.extend_from_slice(&self.value.to_le_bytes());
        out.extend_from_slice(&self.size.to_le_bytes());
    }
}

pub fn emit_elf64(obj: &CompiledObject) -> Vec<u8> {
    let mut shstrtab = StrTable::new();
    let mut strtab = StrTable::new();

    let mut sections: Vec<Section> = Vec::new();
    // Section 0: SHT_NULL
    sections.push(Section {
        name_off: 0,
        sh_type: SHT_NULL,
        sh_flags: 0,
        sh_link: 0,
        sh_info: 0,
        sh_addralign: 0,
        sh_entsize: 0,
        data: Vec::new(),
    });

    // Optional .rodata section.
    let rodata_shndx = if !obj.rodata.is_empty() {
        let idx = sections.len() as u16;
        sections.push(Section {
            name_off: shstrtab.add(".rodata"),
            sh_type: SHT_PROGBITS,
            sh_flags: SHF_ALLOC,
            sh_link: 0,
            sh_info: 0,
            sh_addralign: 8,
            sh_entsize: 0,
            data: obj.rodata.clone(),
        });
        Some(idx)
    } else {
        None
    };

    // Optional .data section (zero-initialized writable counters and tracked TGIDs).
    let data_shndx = if obj.data_size > 0 {
        let idx = sections.len() as u16;
        sections.push(Section {
            name_off: shstrtab.add(".data"),
            sh_type: SHT_PROGBITS,
            sh_flags: SHF_ALLOC | SHF_WRITE,
            sh_link: 0,
            sh_info: 0,
            sh_addralign: 8,
            sh_entsize: 0,
            data: vec![0u8; obj.data_size],
        });
        Some(idx)
    } else {
        None
    };

    // license section ("GPL\0").
    sections.push(Section {
        name_off: shstrtab.add("license"),
        sh_type: SHT_PROGBITS,
        sh_flags: SHF_ALLOC,
        sh_link: 0,
        sh_info: 0,
        sh_addralign: 1,
        sh_entsize: 0,
        data: b"GPL\0".to_vec(),
    });

    // Program sections.
    let mut prog_shndxs: Vec<u16> = Vec::with_capacity(obj.sections.len());
    for prog in &obj.sections {
        let mut code = Vec::with_capacity(prog.insns.len() * 8);
        for insn in &prog.insns {
            code.extend_from_slice(&insn.to_le_bytes());
        }
        let shndx = sections.len() as u16;
        sections.push(Section {
            name_off: shstrtab.add(&prog.section_name),
            sh_type: SHT_PROGBITS,
            sh_flags: SHF_ALLOC | SHF_EXECINSTR,
            sh_link: 0,
            sh_info: 0,
            sh_addralign: 8,
            sh_entsize: 0,
            data: code,
        });
        prog_shndxs.push(shndx);
    }

    // Build symbol table: local section symbols first, then globals.
    let mut syms: Vec<Sym> = Vec::new();
    // Symbol 0: null symbol.
    syms.push(Sym {
        name_off: 0,
        info: 0,
        shndx: 0,
        value: 0,
        size: 0,
    });

    let rodata_sym = rodata_shndx.map(|shndx| {
        let idx = syms.len() as u32;
        syms.push(Sym {
            name_off: 0,
            info: (STB_LOCAL << 4) | STT_SECTION,
            shndx,
            value: 0,
            size: 0,
        });
        idx
    });
    let data_sym = data_shndx.map(|shndx| {
        let idx = syms.len() as u32;
        syms.push(Sym {
            name_off: 0,
            info: (STB_LOCAL << 4) | STT_SECTION,
            shndx,
            value: 0,
            size: 0,
        });
        idx
    });

    let first_global_sym = syms.len() as u32;

    // Defined global function symbol for each BPF program section.
    for (prog, &shndx) in obj.sections.iter().zip(&prog_shndxs) {
        syms.push(Sym {
            name_off: strtab.add(&prog.func_name),
            info: (STB_GLOBAL << 4) | STT_FUNC,
            shndx,
            value: 0,
            size: (prog.insns.len() * 8) as u64,
        });
    }

    // Collect deterministic undefined symbols (kfuncs + optional fexit retval sentinel).
    let mut undef_syms: BTreeMap<String, u32> = BTreeMap::new();
    for prog in &obj.sections {
        for rel in &prog.relocs {
            match rel {
                CompiledReloc::Kfunc { symbol, .. } => {
                    undef_syms.entry(symbol.clone()).or_insert(0);
                }
                CompiledReloc::FexitRetval { .. } => {
                    undef_syms.entry(FEXIT_RETVAL_SYM.to_string()).or_insert(0);
                }
                CompiledReloc::UprobeSym { .. } => {
                    undef_syms
                        .entry(UPROBE_SYM_RELOC_SYM.to_string())
                        .or_insert(0);
                }
                CompiledReloc::Rodata { .. } | CompiledReloc::Data { .. } => {}
            }
        }
    }
    for (sym_name, slot) in &mut undef_syms {
        let idx = syms.len() as u32;
        syms.push(Sym {
            name_off: strtab.add(sym_name),
            info: (STB_GLOBAL << 4) | STT_NOTYPE,
            shndx: 0, // SHN_UNDEF
            value: 0,
            size: 0,
        });
        *slot = idx;
    }

    // Pre-calculate section indices for .rel*, .symtab, .strtab, .shstrtab.
    let rel_section_count = obj.sections.iter().filter(|s| !s.relocs.is_empty()).count();
    let symtab_shndx = (sections.len() + rel_section_count) as u32;
    let strtab_shndx = symtab_shndx + 1;
    let shstrtab_shndx = symtab_shndx + 2;

    // Emit SHT_REL sections.
    for (prog, &prog_shndx) in obj.sections.iter().zip(&prog_shndxs) {
        if prog.relocs.is_empty() {
            continue;
        }
        let mut rel_data = Vec::with_capacity(prog.relocs.len() * 16);
        for rel in &prog.relocs {
            let (insn_idx, sym_idx, rtype) = match rel {
                CompiledReloc::Rodata { insn_idx } => (
                    *insn_idx,
                    rodata_sym.expect("rodata reloc requires .rodata section"),
                    R_BPF_64_64,
                ),
                CompiledReloc::Data { insn_idx } => (
                    *insn_idx,
                    data_sym.expect("data reloc requires .data section"),
                    R_BPF_64_64,
                ),
                CompiledReloc::Kfunc { insn_idx, symbol } => {
                    (*insn_idx, undef_syms[symbol], R_BPF_64_32)
                }
                CompiledReloc::FexitRetval { insn_idx } => {
                    (*insn_idx, undef_syms[FEXIT_RETVAL_SYM], R_FALSIM_FEXIT_RETVAL)
                }
                CompiledReloc::UprobeSym { insn_idx } => (
                    *insn_idx,
                    undef_syms[UPROBE_SYM_RELOC_SYM],
                    R_FALSIM_UPROBE_SYM,
                ),
            };
            let r_offset = (insn_idx * 8) as u64;
            let r_info = ((sym_idx as u64) << 32) | (rtype as u64);
            rel_data.extend_from_slice(&r_offset.to_le_bytes());
            rel_data.extend_from_slice(&r_info.to_le_bytes());
        }
        let rel_name = format!(".rel{}", prog.section_name);
        sections.push(Section {
            name_off: shstrtab.add(&rel_name),
            sh_type: SHT_REL,
            sh_flags: 0,
            sh_link: symtab_shndx,
            sh_info: prog_shndx as u32,
            sh_addralign: 8,
            sh_entsize: 16,
            data: rel_data,
        });
    }

    // .symtab
    let mut sym_data = Vec::with_capacity(syms.len() * 24);
    for sym in &syms {
        sym.write_to(&mut sym_data);
    }
    sections.push(Section {
        name_off: shstrtab.add(".symtab"),
        sh_type: SHT_SYMTAB,
        sh_flags: 0,
        sh_link: strtab_shndx,
        sh_info: first_global_sym,
        sh_addralign: 8,
        sh_entsize: 24,
        data: sym_data,
    });

    // .strtab
    sections.push(Section {
        name_off: shstrtab.add(".strtab"),
        sh_type: SHT_STRTAB,
        sh_flags: 0,
        sh_link: 0,
        sh_info: 0,
        sh_addralign: 1,
        sh_entsize: 0,
        data: strtab.bytes,
    });

    // .shstrtab
    let shstrtab_name_off = shstrtab.add(".shstrtab");
    sections.push(Section {
        name_off: shstrtab_name_off,
        sh_type: SHT_STRTAB,
        sh_flags: 0,
        sh_link: 0,
        sh_info: 0,
        sh_addralign: 1,
        sh_entsize: 0,
        data: shstrtab.bytes,
    });

    // Lay out binary: 64-byte Elf64_Ehdr, then aligned section payloads, then Elf64_Shdr table.
    let mut out = vec![0u8; 64];
    let mut offsets = vec![0u64; sections.len()];
    for (idx, sec) in sections.iter().enumerate() {
        if sec.sh_type == SHT_NULL {
            continue;
        }
        let align = sec.sh_addralign.max(1) as usize;
        let rem = out.len() % align;
        if rem != 0 {
            out.resize(out.len() + (align - rem), 0);
        }
        offsets[idx] = out.len() as u64;
        out.extend_from_slice(&sec.data);
    }

    // Align section header table to 8 bytes.
    let rem = out.len() % 8;
    if rem != 0 {
        out.resize(out.len() + (8 - rem), 0);
    }
    let e_shoff = out.len() as u64;

    for (idx, sec) in sections.iter().enumerate() {
        out.extend_from_slice(&sec.name_off.to_le_bytes()); // sh_name
        out.extend_from_slice(&sec.sh_type.to_le_bytes()); // sh_type
        out.extend_from_slice(&sec.sh_flags.to_le_bytes()); // sh_flags
        out.extend_from_slice(&0u64.to_le_bytes()); // sh_addr
        out.extend_from_slice(&offsets[idx].to_le_bytes()); // sh_offset
        out.extend_from_slice(&(sec.data.len() as u64).to_le_bytes()); // sh_size
        out.extend_from_slice(&sec.sh_link.to_le_bytes()); // sh_link
        out.extend_from_slice(&sec.sh_info.to_le_bytes()); // sh_info
        out.extend_from_slice(&sec.sh_addralign.to_le_bytes()); // sh_addralign
        out.extend_from_slice(&sec.sh_entsize.to_le_bytes()); // sh_entsize
    }

    // Write 64-byte Elf64_Ehdr.
    out[0..4].copy_from_slice(b"\x7fELF");
    out[4] = ELFCLASS64;
    out[5] = ELFDATA2LSB;
    out[6] = EV_CURRENT;
    out[16..18].copy_from_slice(&ET_REL.to_le_bytes());
    out[18..20].copy_from_slice(&EM_BPF.to_le_bytes());
    out[20..24].copy_from_slice(&1u32.to_le_bytes()); // e_version
    out[40..48].copy_from_slice(&e_shoff.to_le_bytes());
    out[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
    out[58..60].copy_from_slice(&64u16.to_le_bytes()); // e_shentsize
    out[60..62].copy_from_slice(&(sections.len() as u16).to_le_bytes()); // e_shnum
    out[62..64].copy_from_slice(&(shstrtab_shndx as u16).to_le_bytes()); // e_shstrndx

    out
}
