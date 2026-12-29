#![no_std]
#![no_main]

//! Standalone freestanding Linux AArch64 ELF + `PT_INTERP` launcher for testing
//! and benchmarking `falsim_swcount::runtime` on unmodified binaries outside VMs.

use core::arch::global_asm;
use core::panic::PanicInfo;
use core::ptr;

use falsim_swcount::linux_sys::{
    self, AT_FDCWD, MAP_ANONYMOUS, MAP_FIXED, MAP_NORESERVE, MAP_PRIVATE, O_RDONLY, PATH_MAX,
    PROT_EXEC, PROT_NONE, PROT_READ, PROT_WRITE, S_IFMT, S_IFREG, Stat, X_OK,
};
use falsim_swcount::runtime;

const PT_LOAD: u32 = 1;
const PT_INTERP: u32 = 3;
const PT_PHDR: u32 = 6;
const PF_X: u32 = 1;
const PF_W: u32 = 2;
const PF_R: u32 = 4;
const ET_EXEC: u16 = 2;
const ET_DYN: u16 = 3;
const EM_AARCH64: u16 = 183;
/// Reserved virtual address range occupied by `falsim-swcount` itself
/// (`--image-base=0x60000000`). Static `ET_EXEC` binaries overlapping this
/// range are rejected cleanly instead of overwriting the running loader.
const SELF_IMAGE_LO: u64 = 0x6000_0000;
const SELF_IMAGE_HI: u64 = 0x6020_0000;

const AT_NULL: u64 = 0;
const AT_PHDR: u64 = 3;
const AT_PHENT: u64 = 4;
const AT_PHNUM: u64 = 5;
const AT_BASE: u64 = 7;
const AT_ENTRY: u64 = 9;
const AT_EXECFN: u64 = 31;

#[derive(Clone, Copy)]
#[repr(C)]
struct Elf64Ehdr {
    e_ident: [u8; 16],
    e_type: u16,
    e_machine: u16,
    e_version: u32,
    e_entry: u64,
    e_phoff: u64,
    e_shoff: u64,
    e_flags: u32,
    e_ehsize: u16,
    e_phentsize: u16,
    e_phnum: u16,
    e_shentsize: u16,
    e_shnum: u16,
    e_shstrndx: u16,
}

#[derive(Clone, Copy, Default)]
#[repr(C)]
struct Elf64Phdr {
    p_type: u32,
    p_flags: u32,
    p_offset: u64,
    p_vaddr: u64,
    p_paddr: u64,
    p_filesz: u64,
    p_memsz: u64,
    p_align: u64,
}

#[derive(Clone, Copy)]
#[repr(C)]
struct Elf64Auxv {
    a_type: u64,
    a_val: u64,
}

struct LoadedElf {
    entry: u64,
    load_bias: u64,
    phdr_vaddr: u64,
    phent: u16,
    phnum: u16,
    interp: [u8; 256],
    has_interp: bool,
}

#[panic_handler]
fn panic(_info: &PanicInfo<'_>) -> ! {
    linux_sys::write_stderr(b"falsim-swcount: panic\n");
    linux_sys::exit_group(126);
}

fn read_exact(fd: i32, off: i64, buf: &mut [u8]) -> bool {
    let mut got = 0usize;
    while got < buf.len() {
        // SAFETY: `buf[got..]` is writable for `buf.len() - got` bytes;
        // `pread64` never mutates the file descriptor offset.
        let r = unsafe {
            linux_sys::pread64(
                fd,
                buf.as_mut_ptr().add(got),
                buf.len() - got,
                off.saturating_add(got as i64),
            )
        };
        if r <= 0 {
            return false;
        }
        got += r as usize;
    }
    true
}

const fn elf_prot(pf: u32) -> i32 {
    let mut p = 0;
    if (pf & PF_R) != 0 {
        p |= PROT_READ;
    }
    if (pf & PF_W) != 0 {
        p |= PROT_WRITE;
    }
    if (pf & PF_X) != 0 {
        p |= PROT_EXEC;
    }
    p
}

fn load_elf_fd(fd: i32) -> Option<LoadedElf> {
    let mut eh_bytes = [0u8; size_of::<Elf64Ehdr>()];
    if !read_exact(fd, 0, &mut eh_bytes) {
        linux_sys::close(fd);
        return None;
    }
    // SAFETY: `eh_bytes` is the exact size of `Elf64Ehdr` (POD repr(C)).
    let eh: Elf64Ehdr = unsafe { ptr::read_unaligned(eh_bytes.as_ptr().cast::<Elf64Ehdr>()) };
    if &eh.e_ident[0..4] != b"\x7fELF"
        || eh.e_ident[4] != 2 // ELFCLASS64
        || eh.e_ident[5] != 1 // ELFDATA2LSB
        || eh.e_machine != EM_AARCH64
        || (eh.e_type != ET_EXEC && eh.e_type != ET_DYN)
        || eh.e_phnum == 0
        || eh.e_phnum > 32
        || usize::from(eh.e_phentsize) != size_of::<Elf64Phdr>()
    {
        linux_sys::close(fd);
        return None;
    }

    let mut phdrs = [Elf64Phdr::default(); 32];
    let ph_bytes_len = usize::from(eh.e_phnum) * size_of::<Elf64Phdr>();
    // SAFETY: `phdrs` is contiguous repr(C) POD memory of at least `ph_bytes_len` bytes.
    let ph_slice = unsafe {
        core::slice::from_raw_parts_mut(phdrs.as_mut_ptr().cast::<u8>(), ph_bytes_len)
    };
    if !read_exact(fd, eh.e_phoff as i64, ph_slice) {
        linux_sys::close(fd);
        return None;
    }

    let mut min_vaddr = u64::MAX;
    let mut max_vaddr = 0u64;
    let mut has_load = false;
    let mut interp = [0u8; 256];
    let mut has_interp = false;

    for ph in &phdrs[..usize::from(eh.e_phnum)] {
        if ph.p_type == PT_LOAD {
            if ph.p_filesz > ph.p_memsz {
                linux_sys::close(fd);
                return None;
            }
            let end_raw = ph.p_vaddr.checked_add(ph.p_memsz)?;
            let hi = end_raw.checked_add(0xFFF)? & !0xFFF;
            let lo = ph.p_vaddr & !0xFFF;
            if hi < lo {
                linux_sys::close(fd);
                return None;
            }
            if eh.e_type == ET_EXEC && lo < SELF_IMAGE_HI && hi > SELF_IMAGE_LO {
                linux_sys::write_stderr(
                    b"falsim-swcount: static ELF overlaps loader address range\n",
                );
                linux_sys::close(fd);
                return None;
            }
            if lo < min_vaddr {
                min_vaddr = lo;
            }
            if hi > max_vaddr {
                max_vaddr = hi;
            }
            has_load = true;
        } else if ph.p_type == PT_INTERP && ph.p_filesz > 0 && (ph.p_filesz as usize) < interp.len()
        {
            let n = ph.p_filesz as usize;
            if !read_exact(fd, ph.p_offset as i64, &mut interp[..n]) {
                linux_sys::close(fd);
                return None;
            }
            interp[n] = 0;
            has_interp = true;
        }
    }
    if !has_load || max_vaddr <= min_vaddr {
        linux_sys::close(fd);
        return None;
    }

    let mut bias = 0u64;
    if eh.e_type == ET_DYN {
        let total = (max_vaddr - min_vaddr) as usize;
        // SAFETY: Reserving address range for PIE / shared object with `PROT_NONE`.
        let resv = unsafe {
            linux_sys::mmap(0, total, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0)
        };
        if linux_sys::is_err(resv) {
            linux_sys::close(fd);
            return None;
        }
        bias = (resv as u64).wrapping_sub(min_vaddr);
    }

    let mut phdr_vaddr = 0u64;
    for ph in &phdrs[..usize::from(eh.e_phnum)] {
        if ph.p_type == PT_PHDR {
            phdr_vaddr = bias.wrapping_add(ph.p_vaddr);
        }
        if ph.p_type != PT_LOAD {
            continue;
        }
        let seg_start = bias.wrapping_add(ph.p_vaddr) & !0xFFF;
        let seg_end =
            (bias.wrapping_add(ph.p_vaddr).wrapping_add(ph.p_memsz).wrapping_add(0xFFF)) & !0xFFF;
        let file_off_aligned = (ph.p_offset & !0xFFF) as i64;
        let final_prot = elf_prot(ph.p_flags);

        if ph.p_filesz > 0 {
            let file_end =
                (bias.wrapping_add(ph.p_vaddr).wrapping_add(ph.p_filesz).wrapping_add(0xFFF))
                    & !0xFFF;
            let file_map_len = (file_end - seg_start) as usize;
            let mut init_prot = final_prot;
            if (ph.p_flags & PF_W) != 0 || ph.p_memsz > ph.p_filesz {
                init_prot |= PROT_WRITE;
            }
            // SAFETY: Mapping ELF segment into reserved target address space.
            let m = unsafe {
                linux_sys::mmap(
                    seg_start,
                    file_map_len,
                    init_prot,
                    MAP_PRIVATE | MAP_FIXED,
                    fd,
                    file_off_aligned,
                )
            };
            if linux_sys::is_err(m) {
                linux_sys::close(fd);
                return None;
            }
            let bss_start = bias.wrapping_add(ph.p_vaddr).wrapping_add(ph.p_filesz);
            if (ph.p_flags & PF_W) != 0 && file_end > bss_start {
                // Linux padzero() zeroes through page end (required by glibc ld.so minimal_malloc).
                // SAFETY: `bss_start..file_end` was just mapped writable above.
                unsafe {
                    ptr::write_bytes(bss_start as *mut u8, 0, (file_end - bss_start) as usize);
                }
            }
            if ph.p_memsz > ph.p_filesz && seg_end > file_end {
                // SAFETY: Anonymous zeroed BSS pages within the reserved segment range.
                let bm = unsafe {
                    linux_sys::mmap(
                        file_end,
                        (seg_end - file_end) as usize,
                        final_prot,
                        MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED,
                        -1,
                        0,
                    )
                };
                if linux_sys::is_err(bm) {
                    linux_sys::close(fd);
                    return None;
                }
            }
            if init_prot != final_prot {
                // SAFETY: Restoring segment protection after BSS zeroing.
                let _ = unsafe { linux_sys::mprotect(seg_start, file_map_len, final_prot) };
            }
        } else {
            // SAFETY: Pure anonymous BSS segment.
            let bm = unsafe {
                linux_sys::mmap(
                    seg_start,
                    (seg_end - seg_start) as usize,
                    final_prot,
                    MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED,
                    -1,
                    0,
                )
            };
            if linux_sys::is_err(bm) {
                linux_sys::close(fd);
                return None;
            }
        }

        if phdr_vaddr == 0
            && eh.e_phoff >= ph.p_offset
            && eh.e_phoff < ph.p_offset.wrapping_add(ph.p_filesz)
        {
            phdr_vaddr = bias.wrapping_add(ph.p_vaddr).wrapping_add(eh.e_phoff - ph.p_offset);
        }
    }

    linux_sys::close(fd);
    Some(LoadedElf {
        entry: bias.wrapping_add(eh.e_entry),
        load_bias: bias,
        phdr_vaddr,
        phent: eh.e_phentsize,
        phnum: eh.e_phnum,
        interp,
        has_interp,
    })
}

fn load_elf_file(path: *const u8, check_exec: bool) -> Option<LoadedElf> {
    if check_exec {
        // SAFETY: `path` is a NUL-terminated C string.
        if linux_sys::is_err(unsafe { linux_sys::faccessat(AT_FDCWD, path, X_OK) }) {
            return None;
        }
    }
    // SAFETY: `path` is a NUL-terminated C string from `argv` or `PT_INTERP`.
    let fd = unsafe { linux_sys::openat(AT_FDCWD, path, O_RDONLY, 0) };
    if linux_sys::is_err(fd) {
        linux_sys::write_stderr(b"falsim-swcount: cannot open ");
        // SAFETY: `path` is NUL-terminated.
        linux_sys::write_stderr(unsafe { linux_sys::cstr_bytes(path) });
        linux_sys::write_stderr(b"\n");
        return None;
    }
    let fd = fd as i32;
    let mut st = Stat::default();
    // SAFETY: `&mut st` is writable.
    if linux_sys::is_err(unsafe { linux_sys::fstat(fd, &raw mut st) })
        || (st.st_mode & S_IFMT) != S_IFREG
    {
        linux_sys::close(fd);
        return None;
    }
    load_elf_fd(fd)
}

/// # Safety
/// Called exclusively from `_start` with the kernel-constructed Linux initial stack pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn swc_exec_main(init_sp: *const u64) -> ! {
    // SAFETY: Linux places `argc`, `argv`, `NULL`, `envp`, `NULL`, `auxv` at `init_sp`.
    let argc = unsafe { *init_sp } as usize;
    // SAFETY: `argv` starts immediately after `argc`.
    let argv = unsafe { init_sp.add(1) }.cast::<*const u8>();
    // SAFETY: `envp` starts immediately after `argv[argc] == NULL`.
    let envp = unsafe { argv.add(argc + 1) };

    if argc < 2 {
        linux_sys::write_stderr(b"usage: falsim-swcount /path/to/binary [args...]\n");
        linux_sys::exit_group(2);
    }

    let mut envc = 0usize;
    // SAFETY: `envp` is NULL-terminated.
    while !unsafe { *envp.add(envc) }.is_null() {
        envc += 1;
    }
    // SAFETY: `auxv` follows the NULL terminating `envp`.
    let our_auxv = unsafe { envp.add(envc + 1) }.cast::<Elf64Auxv>();

    // Support:
    //   falsim-swcount [--vmm] /path/to/bin [args...]
    //   falsim-swcount [--vmm] --exec /path/to/bin <guest_argv0> [guest_args...]
    //   falsim-swcount [--vmm] --exec-fd <fd> <path_label> <guest_argv0> [guest_args...]
    let mut pos = 1usize;
    let mut require_vmm = false;
    // SAFETY: `argc >= 2` so `argv[1]` is valid.
    if unsafe { linux_sys::cstr_bytes(*argv.add(pos)) } == b"--vmm" {
        require_vmm = true;
        pos += 1;
        if pos >= argc {
            linux_sys::exit_group(2);
        }
    }

    // SAFETY: `pos < argc` so `argv[pos]` is valid.
    let mode_arg = unsafe { linux_sys::cstr_bytes(*argv.add(pos)) };
    let (preopened_fd, target_path, guest_argv_start, guest_argc) = if mode_arg == b"--exec" {
        if pos + 3 > argc {
            linux_sys::write_stderr(
                b"usage: falsim-swcount [--vmm] --exec /path/to/binary <argv0> [args...]\n",
            );
            linux_sys::exit_group(2);
        }
        // SAFETY: `pos + 3 <= argc`.
        (None, unsafe { *argv.add(pos + 1) }, pos + 2, argc - (pos + 2))
    } else if mode_arg == b"--exec-fd" {
        if pos + 4 > argc {
            linux_sys::write_stderr(
                b"usage: falsim-swcount [--vmm] --exec-fd <fd> <label> <argv0> [args...]\n",
            );
            linux_sys::exit_group(2);
        }
        // SAFETY: `pos + 4 <= argc`.
        let fd_num = linux_sys::parse_u64(unsafe { linux_sys::cstr_bytes(*argv.add(pos + 1)) }) as i32;
        // SAFETY: `pos + 4 <= argc`.
        (Some(fd_num), unsafe { *argv.add(pos + 2) }, pos + 3, argc - (pos + 3))
    } else {
        // SAFETY: `pos < argc`.
        (None, unsafe { *argv.add(pos) }, pos, argc - pos)
    };

    // Resolve `#!` shebang scripts directly when launched by path (supports
    // up to 4 nested shebang levels, matching Linux `binfmt_script`).
    let mut cur_path = [0u8; PATH_MAX];
    // SAFETY: `target_path` is a NUL-terminated C string.
    let tp_bytes = unsafe { linux_sys::cstr_bytes(target_path) };
    if tp_bytes.len() >= cur_path.len() {
        linux_sys::write_stderr(b"falsim-swcount: target path exceeds PATH_MAX\n");
        linux_sys::exit_group(126);
    }
    cur_path[..tp_bytes.len()].copy_from_slice(tp_bytes);
    cur_path[tp_bytes.len()] = 0;

    let mut sb_bufs = [[0u8; 256]; 8];
    let mut sb_ptrs = [ptr::null::<u8>(); 12];
    let mut n_sb = 0usize;
    let mut sb_used = 0usize;
    let mut has_script = false;

    if preopened_fd.is_none() {
        for _ in 0..4 {
            // SAFETY: `cur_path` is NUL-terminated.
            if linux_sys::is_err(unsafe { linux_sys::faccessat(AT_FDCWD, cur_path.as_ptr(), X_OK) })
            {
                linux_sys::exit_group(126);
            }
            // SAFETY: `cur_path` is NUL-terminated.
            let fd = unsafe { linux_sys::openat(AT_FDCWD, cur_path.as_ptr(), O_RDONLY, 0) };
            if linux_sys::is_err(fd) {
                break;
            }
            let mut st = Stat::default();
            // SAFETY: `&mut st` is writable.
            if linux_sys::is_err(unsafe { linux_sys::fstat(fd as i32, &raw mut st) })
                || (st.st_mode & S_IFMT) != S_IFREG
            {
                linux_sys::close(fd as i32);
                linux_sys::exit_group(126);
            }
            let mut hdr = [0u8; 256];
            // SAFETY: `hdr` is writable.
            let nr = unsafe { linux_sys::read(fd as i32, hdr.as_mut_ptr(), hdr.len()) };
            linux_sys::close(fd as i32);
            if nr <= 0 {
                break;
            }
            let Some((interp, opt_arg)) = runtime::parse_shebang(&hdr[..nr as usize]) else {
                break;
            };
            has_script = true;
            if sb_used + 2 > sb_bufs.len() || n_sb + 2 > sb_ptrs.len() {
                break;
            }
            let mut level = [ptr::null::<u8>(); 2];
            let mut ln = 0usize;
            let in_len = interp.len().min(255);
            sb_bufs[sb_used][..in_len].copy_from_slice(&interp[..in_len]);
            sb_bufs[sb_used][in_len] = 0;
            level[ln] = sb_bufs[sb_used].as_ptr();
            ln += 1;
            sb_used += 1;
            if let Some(arg) = opt_arg {
                let an = arg.len().min(255);
                sb_bufs[sb_used][..an].copy_from_slice(&arg[..an]);
                sb_bufs[sb_used][an] = 0;
                level[ln] = sb_bufs[sb_used].as_ptr();
                ln += 1;
                sb_used += 1;
            }
            for i in (0..n_sb).rev() {
                sb_ptrs[i + ln] = sb_ptrs[i];
            }
            sb_ptrs[..ln].copy_from_slice(&level[..ln]);
            n_sb += ln;
            cur_path[..in_len].copy_from_slice(&interp[..in_len]);
            cur_path[in_len] = 0;
        }
    }

    let resolved_target = if has_script { cur_path.as_ptr() } else { target_path };

    // Set `/proc/self/comm` to the basename of `resolved_target` so `ps` and kernel
    // traces show the real guest binary name instead of `falsim-swcount`.
    // SAFETY: `resolved_target` is a NUL-terminated C string.
    let tbytes = unsafe { linux_sys::cstr_bytes(resolved_target) };
    let mut base_off = 0usize;
    for (idx, &b) in tbytes.iter().enumerate() {
        if b == b'/' && idx + 1 < tbytes.len() {
            base_off = idx + 1;
        }
    }
    // SAFETY: `base_off < tbytes.len()` within NUL-terminated `resolved_target`.
    unsafe { linux_sys::set_comm(resolved_target.add(base_off)) };

    let target = match preopened_fd {
        Some(fd) => load_elf_fd(fd),
        None => load_elf_file(resolved_target, true),
    };
    let Some(target) = target else {
        linux_sys::exit_group(127);
    };

    let (start_pc, at_base) = if target.has_interp {
        let Some(interp) = load_elf_file(target.interp.as_ptr(), false) else {
            linux_sys::exit_group(127);
        };
        (interp.entry, interp.load_bias)
    } else {
        (target.entry, 0)
    };

    let stack_sz: usize = 8 * 1024 * 1024;
    // SAFETY: Anonymous RW guest stack allocation.
    let stack_mem = unsafe {
        linux_sys::mmap(
            0,
            stack_sz,
            PROT_READ | PROT_WRITE,
            MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE,
            -1,
            0,
        )
    };
    if linux_sys::is_err(stack_mem) {
        linux_sys::exit_group(126);
    }

    let mut auxc = 0usize;
    while auxc < 64 {
        // SAFETY: `our_auxv` ends at `AT_NULL`.
        if unsafe { (*our_auxv.add(auxc)).a_type } == AT_NULL {
            break;
        }
        auxc += 1;
    }

    let final_guest_argc = if has_script {
        n_sb + 1 + guest_argc.saturating_sub(1)
    } else {
        guest_argc
    };
    let n_words = 1 + final_guest_argc + 1 + envc + 1 + (auxc + 8) * 2;
    let stack_top = (stack_mem as u64).wrapping_add(stack_sz as u64);
    let gsp = (stack_top.wrapping_sub(((n_words * 8 + 255) & !15) as u64)) as *mut u64;
    let mut p = gsp;

    let mut push = |v: u64| {
        // SAFETY: `p` stays strictly within `gsp..stack_top`.
        unsafe {
            *p = v;
            p = p.add(1);
        }
    };

    push(final_guest_argc as u64);
    if has_script {
        for &sp in sb_ptrs.iter().take(n_sb) {
            push(sp as u64);
        }
        push(target_path as u64);
        for i in 1..guest_argc {
            // SAFETY: `guest_argv_start + i < argc`.
            push(unsafe { *argv.add(guest_argv_start + i) } as u64);
        }
    } else {
        for i in 0..guest_argc {
            // SAFETY: `guest_argv_start + i < argc`.
            push(unsafe { *argv.add(guest_argv_start + i) } as u64);
        }
    }
    push(0);
    for i in 0..envc {
        // SAFETY: `i < envc`.
        push(unsafe { *envp.add(i) } as u64);
    }
    push(0);

    let (mut wrote_phdr, mut wrote_phent, mut wrote_phnum, mut wrote_base, mut wrote_entry) =
        (false, false, false, false, false);
    for i in 0..auxc {
        // SAFETY: `i < auxc`.
        let a = unsafe { *our_auxv.add(i) };
        let val = match a.a_type {
            AT_PHDR => {
                wrote_phdr = true;
                target.phdr_vaddr
            }
            AT_PHENT => {
                wrote_phent = true;
                u64::from(target.phent)
            }
            AT_PHNUM => {
                wrote_phnum = true;
                u64::from(target.phnum)
            }
            AT_BASE => {
                wrote_base = true;
                at_base
            }
            AT_ENTRY => {
                wrote_entry = true;
                target.entry
            }
            AT_EXECFN => resolved_target as u64,
            _ => a.a_val,
        };
        push(a.a_type);
        push(val);
    }
    if !wrote_phdr {
        push(AT_PHDR);
        push(target.phdr_vaddr);
    }
    if !wrote_phent {
        push(AT_PHENT);
        push(u64::from(target.phent));
    }
    if !wrote_phnum {
        push(AT_PHNUM);
        push(u64::from(target.phnum));
    }
    if !wrote_base {
        push(AT_BASE);
        push(at_base);
    }
    if !wrote_entry {
        push(AT_ENTRY);
        push(target.entry);
    }
    push(AT_NULL);
    push(0);

    // SAFETY: `start_pc`, `gsp`, `envp`, and `resolved_target` are valid.
    unsafe { runtime::start(start_pc, gsp as u64, envp, resolved_target, require_vmm) }
}

// Freestanding `-nostdlib` builds on `aarch64-unknown-linux-musl` link against
// `compiler_builtins` outline-atomics helpers that reference `getauxval`.
// Returning 0 selects baseline ARMv8.0 LL/SC atomics safely without libc.
#[cfg(target_os = "linux")]
#[unsafe(no_mangle)]
extern "C" fn getauxval(_type: usize) -> usize {
    0
}

global_asm!(
    r#"
.text
.globl _start
_start:
    mov x0, sp
    bl  swc_exec_main
"#
);
