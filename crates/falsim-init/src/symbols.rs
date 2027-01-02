//! Single-authority ELF64 symbol scanner and uprobe glob matcher shared
//! between `falsim-init` (guest uprobe attachment) and `falsim symbols` (host
//! symbol inspection).
//!
//! Scans `.symtab`, `.dynsym`, and Go `.gopclntab` / `.data.rel.ro.gopclntab`
//! (including stripped PIE Go binaries via `.rela.dyn` / `runtime.moduledata`),
//! maps executable virtual addresses to file offsets via `PT_LOAD` (`PF_X`)
//! headers, deduplicates by file offset deterministically, and matches `*` / `?`
//! globs while treating Go pointer receivers like `(*EtcdServer)` as literal
//! `*`.

use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

use serde::Serialize;

const ELF_MAGIC: [u8; 4] = [0x7f, b'E', b'L', b'F'];
const ELFCLASS64: u8 = 2;
const ELFDATA2LSB: u8 = 1;
const ET_EXEC: u16 = 2;
const ET_DYN: u16 = 3;
const EM_AARCH64: u16 = 183;
const PT_LOAD: u32 = 1;
const PF_X: u32 = 0x1;
const SHT_SYMTAB: u32 = 2;
const SHT_RELA: u32 = 4;
const SHT_DYNSYM: u32 = 11;
const STT_FUNC: u8 = 2;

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

/// Guest-side limits enforced by `falsim-init` during uprobe glob expansion.
pub const MAX_UPROBE_GLOB_MATCHES: usize = 128;
pub const MAX_UPROBE_GLOB_SINGLE_NAME_BYTES: usize = 4096;
pub const MAX_UPROBE_GLOB_NAME_BYTES: usize = 64 * 1024;

/// Which ELF table produced a resolved function symbol.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SymbolSource {
    Symtab,
    Dynsym,
    Gopclntab,
    RawOffset,
}

impl SymbolSource {
    /// Human-readable section/source label for CLI output.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Symtab => ".symtab",
            Self::Dynsym => ".dynsym",
            Self::Gopclntab => ".gopclntab",
            Self::RawOffset => "offset",
        }
    }
}

/// One resolved executable symbol (or raw offset) suitable for a uprobe.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ResolvedSymbol {
    pub name: String,
    pub offset: u64,
    pub source: SymbolSource,
}

/// Counts of candidate executable function symbols inspected in each table.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
pub struct ScanStats {
    pub symtab: usize,
    pub dynsym: usize,
    pub gopclntab: usize,
}

/// Memory and cardinality bounds applied during glob expansion.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MatchLimits {
    pub max_matches: usize,
    pub max_name_bytes: usize,
    pub max_single_name_bytes: usize,
}

impl MatchLimits {
    /// Tight bounds enforced by `falsim-init` inside the guest VM.
    pub const fn guest() -> Self {
        Self {
            max_matches: MAX_UPROBE_GLOB_MATCHES,
            max_name_bytes: MAX_UPROBE_GLOB_NAME_BYTES,
            max_single_name_bytes: MAX_UPROBE_GLOB_SINGLE_NAME_BYTES,
        }
    }

    /// Generous bounds for host-side symbol browsing (`falsim symbols`).
    pub const fn host() -> Self {
        Self {
            max_matches: usize::MAX,
            max_name_bytes: usize::MAX,
            max_single_name_bytes: 16 * 1024,
        }
    }
}

/// Returns `true` when `symbol` contains a wildcard (`*` or `?`), treating Go
/// pointer receivers like `(*EtcdServer)` as literal `*` rather than wildcards.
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

/// Matches `text` against a uprobe glob `pattern` (`*` = any sequence, `?` =
/// any single character, Go pointer receiver `(*T)` = literal `*`).
pub fn uprobe_glob_match(pattern: &str, text: &str) -> bool {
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

/// Lists all executable symbols in `binary_path` matching `pattern` (exact name
/// or glob) using the host's generous match limits.
pub fn list_elf_symbols(
    binary_path: &Path,
    pattern: &str,
    limits: MatchLimits,
) -> Result<(Vec<ResolvedSymbol>, ScanStats), String> {
    let mut file =
        fs::File::open(binary_path).map_err(|e| format!("opening {binary_path:?}: {e}"))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("stat {binary_path:?}: {e}"))?;
    if !meta.is_file() {
        return Err(format!("{binary_path:?} is not a regular file"));
    }
    let is_glob = is_uprobe_glob(pattern);
    resolve_elf_uprobes(&mut file, meta.len(), binary_path, pattern, is_glob, limits)
}

/// Resolves exact or glob uprobe targets in an open ELF64 file, returning
/// deterministically sorted matches deduplicated by file offset alongside
/// scanned-symbol counts.
pub fn resolve_elf_uprobes(
    file: &mut fs::File,
    file_len: u64,
    binary_path: &Path,
    target: &str,
    is_glob: bool,
    limits: MatchLimits,
) -> Result<(Vec<ResolvedSymbol>, ScanStats), String> {
    let mut stats = ScanStats::default();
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
    let e_machine = read_u16(&ehdr, 18);
    let align_4 = e_machine == EM_AARCH64;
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
        return Ok((Vec::new(), stats));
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

    let mut glob_matches: BTreeMap<u64, (String, SymbolSource)> = BTreeMap::new();
    let mut total_name_bytes = 0usize;

    // 1. Scan ELF `.symtab` and `.dynsym` (executable STT_FUNC symbols only).
    for &(_, sh_type, _, sh_offset, sh_size, sh_link, sh_entsize) in &shdrs {
        if (sh_type != SHT_SYMTAB && sh_type != SHT_DYNSYM) || sh_size == 0 {
            continue;
        }
        let source = if sh_type == SHT_SYMTAB {
            SymbolSource::Symtab
        } else {
            SymbolSource::Dynsym
        };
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
            let scanned = collect_elf_glob_symbols(
                &sym_bytes,
                entsize,
                &str_bytes,
                target,
                source,
                &exec_loads,
                file_len,
                align_4,
                binary_path,
                limits,
                &mut glob_matches,
                &mut total_name_bytes,
            )?;
            if sh_type == SHT_SYMTAB {
                stats.symtab += scanned;
            } else {
                stats.dynsym += scanned;
            }
        } else {
            let (found, scanned) =
                find_elf_symbol_vaddr(&sym_bytes, entsize, &str_bytes, target);
            if sh_type == SHT_SYMTAB {
                stats.symtab += scanned;
            } else {
                stats.dynsym += scanned;
            }
            if let Some(vaddr) = found {
                if let Some(foff) = vaddr_to_file_offset(&exec_loads, file_len, vaddr, align_4) {
                    return Ok((
                        vec![ResolvedSymbol {
                            name: target.to_string(),
                            offset: foff,
                            source,
                        }],
                        stats,
                    ));
                }
                return Ok((Vec::new(), stats));
            }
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
                stats.gopclntab += collect_gopclntab_glob_symbols(
                    &pc_bytes,
                    text_base,
                    target,
                    &exec_loads,
                    file_len,
                    align_4,
                    binary_path,
                    limits,
                    &mut glob_matches,
                    &mut total_name_bytes,
                )?;
            } else {
                let (found, scanned) = find_gopclntab_symbol_vaddr(&pc_bytes, text_base, target);
                stats.gopclntab += scanned;
                if let Some(vaddr) = found {
                    if let Some(foff) =
                        vaddr_to_file_offset(&exec_loads, file_len, vaddr, align_4)
                    {
                        return Ok((
                            vec![ResolvedSymbol {
                                name: target.to_string(),
                                offset: foff,
                                source: SymbolSource::Gopclntab,
                            }],
                            stats,
                        ));
                    }
                    return Ok((Vec::new(), stats));
                }
            }
        }
    }

    if !is_glob {
        return Ok((Vec::new(), stats));
    }

    let mut out: Vec<ResolvedSymbol> = glob_matches
        .into_iter()
        .map(|(offset, (name, source))| ResolvedSymbol {
            name,
            offset,
            source,
        })
        .collect();
    out.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.offset.cmp(&b.offset)));
    Ok((out, stats))
}

#[allow(
    clippy::too_many_arguments,
    reason = "deduplicating glob matches tracks bounds, offset map, and diagnostic context"
)]
fn record_glob_match(
    matches: &mut BTreeMap<u64, (String, SymbolSource)>,
    total_name_bytes: &mut usize,
    foff: u64,
    sym_name: &str,
    source: SymbolSource,
    target: &str,
    binary_path: &Path,
    limits: MatchLimits,
) -> Result<(), String> {
    if sym_name.len() > limits.max_single_name_bytes {
        return Err(format!(
            "uprobe glob {target:?} matched oversized symbol ({} bytes > {}) in {binary_path:?}",
            sym_name.len(),
            limits.max_single_name_bytes
        ));
    }
    match matches.get_mut(&foff) {
        Some((existing, existing_src)) => {
            if sym_name < existing.as_str() {
                let new_total = total_name_bytes
                    .saturating_sub(existing.len())
                    .checked_add(sym_name.len())
                    .ok_or_else(|| {
                        format!(
                            "uprobe glob {target:?} retained symbol names exceed {} bytes in {binary_path:?}",
                            limits.max_name_bytes
                        )
                    })?;
                if new_total > limits.max_name_bytes {
                    return Err(format!(
                        "uprobe glob {target:?} retained symbol names exceed {} bytes in {binary_path:?}; narrow the pattern",
                        limits.max_name_bytes
                    ));
                }
                *total_name_bytes = new_total;
                existing.clear();
                existing.push_str(sym_name);
                *existing_src = source;
            }
        }
        None => {
            if matches.len() >= limits.max_matches {
                return Err(format!(
                    "uprobe glob {target:?} matched more than {} symbols in {binary_path:?}; narrow the pattern",
                    limits.max_matches
                ));
            }
            let new_total = total_name_bytes
                .checked_add(sym_name.len())
                .ok_or_else(|| {
                    format!(
                        "uprobe glob {target:?} retained symbol names exceed {} bytes in {binary_path:?}",
                        limits.max_name_bytes
                    )
                })?;
            if new_total > limits.max_name_bytes {
                return Err(format!(
                    "uprobe glob {target:?} retained symbol names exceed {} bytes in {binary_path:?}; narrow the pattern",
                    limits.max_name_bytes
                ));
            }
            *total_name_bytes = new_total;
            matches.insert(foff, (sym_name.to_string(), source));
        }
    }
    Ok(())
}

fn vaddr_to_file_offset(
    exec_loads: &[(u64, u64, u64)],
    file_len: u64,
    vaddr: u64,
    align_4: bool,
) -> Option<u64> {
    for &(p_vaddr, p_offset, p_filesz) in exec_loads {
        if let Some(rel) = vaddr.checked_sub(p_vaddr)
            && rel < p_filesz
            && let Some(foff) = p_offset.checked_add(rel)
            && foff < file_len
            && (!align_4 || foff.is_multiple_of(4))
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
) -> (Option<u64>, usize) {
    if entsize < 24 {
        return (None, 0);
    }
    let mut scanned = 0usize;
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
            if !name.is_empty() {
                scanned += 1;
                if name == target {
                    return (Some(st_value), scanned);
                }
            }
        }
        let Some(next) = off.checked_add(entsize) else {
            break;
        };
        off = next;
    }
    (None, scanned)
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
    source: SymbolSource,
    exec_loads: &[(u64, u64, u64)],
    file_len: u64,
    align_4: bool,
    binary_path: &Path,
    limits: MatchLimits,
    matches: &mut BTreeMap<u64, (String, SymbolSource)>,
    total_name_bytes: &mut usize,
) -> Result<usize, String> {
    if entsize < 24 {
        return Ok(0);
    }
    let mut scanned = 0usize;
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
            if !name.is_empty() {
                scanned += 1;
                if uprobe_glob_match(pattern, name)
                    && let Some(foff) = vaddr_to_file_offset(exec_loads, file_len, st_value, align_4)
                {
                    record_glob_match(
                        matches,
                        total_name_bytes,
                        foff,
                        name,
                        source,
                        pattern,
                        binary_path,
                        limits,
                    )?;
                }
            }
        }
        let Some(next) = off.checked_add(entsize) else {
            break;
        };
        off = next;
    }
    Ok(scanned)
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
    align_4: bool,
    binary_path: &Path,
    limits: MatchLimits,
    matches: &mut BTreeMap<u64, (String, SymbolSource)>,
    total_name_bytes: &mut usize,
) -> Result<usize, String> {
    let Some(hdr) = parse_go_pcln_header(pc) else {
        return Ok(0);
    };
    if text_base == 0 {
        return Ok(0);
    }
    let Ok(nfunc) = usize::try_from(hdr.nfunc) else {
        return Ok(0);
    };
    let Ok(funcname_off) = usize::try_from(hdr.funcname_off) else {
        return Ok(0);
    };
    let Ok(pcln_off) = usize::try_from(hdr.pcln_off) else {
        return Ok(0);
    };
    if funcname_off >= pc.len() || pcln_off >= pc.len() {
        return Ok(0);
    }
    let Some(ftab_bytes) = nfunc.checked_mul(8) else {
        return Ok(0);
    };
    if pcln_off.checked_add(ftab_bytes).is_none_or(|e| e > pc.len()) {
        return Ok(0);
    }
    let mut scanned = 0usize;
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
            if !name.is_empty() {
                scanned += 1;
                if uprobe_glob_match(pattern, name)
                    && let Some(vaddr) = text_base.checked_add(entry_off)
                    && let Some(foff) = vaddr_to_file_offset(exec_loads, file_len, vaddr, align_4)
                {
                    record_glob_match(
                        matches,
                        total_name_bytes,
                        foff,
                        name,
                        SymbolSource::Gopclntab,
                        pattern,
                        binary_path,
                        limits,
                    )?;
                }
            }
        }
    }
    Ok(scanned)
}

fn find_gopclntab_symbol_vaddr(pc: &[u8], text_base: u64, target: &str) -> (Option<u64>, usize) {
    let Some(hdr) = parse_go_pcln_header(pc) else {
        return (None, 0);
    };
    if text_base == 0 {
        return (None, 0);
    }
    let Ok(nfunc) = usize::try_from(hdr.nfunc) else {
        return (None, 0);
    };
    let Ok(funcname_off) = usize::try_from(hdr.funcname_off) else {
        return (None, 0);
    };
    let Ok(pcln_off) = usize::try_from(hdr.pcln_off) else {
        return (None, 0);
    };
    if funcname_off >= pc.len() || pcln_off >= pc.len() {
        return (None, 0);
    }
    let Some(ftab_bytes) = nfunc.checked_mul(8) else {
        return (None, 0);
    };
    if pcln_off.checked_add(ftab_bytes).is_none_or(|e| e > pc.len()) {
        return (None, 0);
    }
    let mut scanned = 0usize;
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
            if !name.is_empty() {
                scanned += 1;
                if name == target {
                    return (text_base.checked_add(entry_off), scanned);
                }
            }
        }
    }
    (None, scanned)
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
) -> Result<Option<u64>, String> {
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
) -> Result<Option<u64>, String> {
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

fn read_bounded_range(
    file: &mut fs::File,
    file_len: u64,
    offset: u64,
    len: u64,
    what: &str,
) -> Result<Vec<u8>, String> {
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

fn cstr_at(tab: &[u8], off: usize) -> &str {
    if off >= tab.len() {
        return "";
    }
    let rest = &tab[off..];
    let end = rest.iter().position(|&b| b == 0).unwrap_or(rest.len());
    std::str::from_utf8(&rest[..end]).unwrap_or("")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gopclntab_and_elf_symtab_resolution_checks() {
        let func_name = b"go.etcd.io/etcd/server/v3/wal.(*WAL).Save\0";
        let funcname_off = 72u64;
        let pcln_off = (72 + func_name.len() + 7) & !7;
        let mut pc = vec![0u8; pcln_off + 16 + 8];
        pc[0..4].copy_from_slice(&GO_PCLN_MAGIC_120.to_le_bytes());
        pc[7] = 8;
        pc[8..16].copy_from_slice(&1u64.to_le_bytes());
        pc[24..32].copy_from_slice(&0x401000u64.to_le_bytes());
        pc[32..40].copy_from_slice(&funcname_off.to_le_bytes());
        pc[64..72].copy_from_slice(&(pcln_off as u64).to_le_bytes());
        pc[72..72 + func_name.len()].copy_from_slice(func_name);
        pc[pcln_off..pcln_off + 4].copy_from_slice(&0x1200u32.to_le_bytes());
        pc[pcln_off + 4..pcln_off + 8].copy_from_slice(&16u32.to_le_bytes());
        pc[pcln_off + 16..pcln_off + 20].copy_from_slice(&0x1200u32.to_le_bytes());
        pc[pcln_off + 20..pcln_off + 24].copy_from_slice(&0i32.to_le_bytes());

        let (vaddr, scanned) = find_gopclntab_symbol_vaddr(
            &pc,
            0x401000,
            "go.etcd.io/etcd/server/v3/wal.(*WAL).Save",
        );
        assert_eq!(vaddr, Some(0x402200));
        assert_eq!(scanned, 1);
        assert_eq!(
            vaddr_to_file_offset(&[(0x401000, 0x1000, 0x20000)], 0x30000, 0x402200, false),
            Some(0x2200)
        );
        assert_eq!(
            vaddr_to_file_offset(&[(0x401000, 0x1000, 0x20000)], 0x30000, 0x402202, true),
            None
        );
        assert_eq!(
            vaddr_to_file_offset(&[(0x401000, 0x1000, 0x20000)], 0x2000, 0x402200, false),
            None
        );

        let mut bad_magic = pc.clone();
        bad_magic[0..4].copy_from_slice(&0xdead_beefu32.to_le_bytes());
        assert_eq!(
            find_gopclntab_symbol_vaddr(&bad_magic, 0x401000, "x").0,
            None
        );
        assert_eq!(
            find_gopclntab_symbol_vaddr(&pc[..16], 0x401000, "x").0,
            None
        );
        let mut huge_nfunc = pc.clone();
        huge_nfunc[8..16].copy_from_slice(&u64::MAX.to_le_bytes());
        assert_eq!(
            find_gopclntab_symbol_vaddr(&huge_nfunc, 0x401000, "x").0,
            None
        );

        let mut strtab = Vec::new();
        strtab.push(0);
        let fn_name_off = strtab.len() as u32;
        strtab.extend_from_slice(b"uprobe_stage_one\0");
        let data_name_off = strtab.len() as u32;
        strtab.extend_from_slice(b"data_label\0");
        let mut symtab = vec![0u8; 72];
        symtab[24..28].copy_from_slice(&fn_name_off.to_le_bytes());
        symtab[28] = (1 << 4) | STT_FUNC;
        symtab[30..32].copy_from_slice(&1u16.to_le_bytes());
        symtab[32..40].copy_from_slice(&0x401234u64.to_le_bytes());
        symtab[48..52].copy_from_slice(&data_name_off.to_le_bytes());
        symtab[52] = 1 << 4;
        symtab[54..56].copy_from_slice(&2u16.to_le_bytes());
        symtab[56..64].copy_from_slice(&0x600000u64.to_le_bytes());
        assert_eq!(
            find_elf_symbol_vaddr(&symtab, 24, &strtab, "uprobe_stage_one").0,
            Some(0x401234)
        );
        assert_eq!(
            find_elf_symbol_vaddr(&symtab, 24, &strtab, "data_label").0,
            None
        );
        assert_eq!(
            find_elf_symbol_vaddr(&symtab, 24, &strtab, "missing_symbol").0,
            None
        );
    }
}
