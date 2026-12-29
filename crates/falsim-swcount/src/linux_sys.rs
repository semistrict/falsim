//! Raw freestanding Linux AArch64 `SVC #0` syscall wrappers and tiny formatting helpers.

use core::arch::asm;

pub const SYS_FCNTL: i64 = 25;
pub const SYS_FACCESSAT: i64 = 48;
pub const SYS_OPENAT: i64 = 56;
pub const SYS_CLOSE: i64 = 57;
pub const SYS_LSEEK: i64 = 62;
pub const SYS_READ: i64 = 63;
pub const SYS_WRITE: i64 = 64;
pub const SYS_PREAD64: i64 = 67;
pub const SYS_READLINKAT: i64 = 78;
pub const SYS_FSTAT: i64 = 80;
pub const SYS_EXIT: i64 = 93;
pub const SYS_EXIT_GROUP: i64 = 94;
pub const SYS_CLOCK_GETTIME: i64 = 113;
pub const SYS_SCHED_YIELD: i64 = 124;
pub const SYS_TGKILL: i64 = 131;
pub const SYS_RT_SIGACTION: i64 = 134;
pub const SYS_RT_SIGPROCMASK: i64 = 135;
pub const SYS_PRCTL: i64 = 167;
pub const SYS_GETPID: i64 = 172;
pub const SYS_GETTID: i64 = 178;
pub const SYS_MUNMAP: i64 = 215;
pub const SYS_MREMAP: i64 = 216;
pub const SYS_CLONE: i64 = 220;
pub const SYS_EXECVE: i64 = 221;
pub const SYS_MMAP: i64 = 222;
pub const SYS_MPROTECT: i64 = 226;
pub const SYS_MSYNC: i64 = 227;
pub const SYS_PROCESS_VM_READV: i64 = 270;
pub const SYS_PROCESS_VM_WRITEV: i64 = 271;
pub const SYS_EXECVEAT: i64 = 281;
pub const SYS_CLONE3: i64 = 435;

pub const AT_FDCWD: i32 = -100;
pub const AT_SYMLINK_NOFOLLOW: i32 = 0x100;
pub const AT_EMPTY_PATH: i32 = 0x1000;
pub const O_RDONLY: i32 = 0;
pub const O_RDWR: i32 = 2;
pub const O_NOFOLLOW: i32 = 0o100000;
pub const O_CLOEXEC: i32 = 0x80000;
pub const F_SETFD: i32 = 2;
pub const F_DUPFD_CLOEXEC: i32 = 1030;
pub const X_OK: i32 = 1;
pub const PR_SET_NAME: u64 = 15;
pub const MS_SYNC: i32 = 4;
pub const PATH_MAX: usize = 4096;

pub const ENOENT: i64 = -2;
pub const ESRCH: i64 = -3;
pub const E2BIG: i64 = -7;
pub const ENOEXEC: i64 = -8;
pub const EACCES: i64 = -13;
pub const EFAULT: i64 = -14;
pub const EISDIR: i64 = -21;
pub const EINVAL: i64 = -22;
pub const ENAMETOOLONG: i64 = -36;

pub const S_IFMT: u32 = 0o170000;
pub const S_IFDIR: u32 = 0o040000;
pub const S_IFREG: u32 = 0o100000;

pub const PROT_NONE: i32 = 0x0;
pub const PROT_READ: i32 = 0x1;
pub const PROT_WRITE: i32 = 0x2;
pub const PROT_EXEC: i32 = 0x4;

pub const MAP_SHARED: i32 = 0x01;
pub const MAP_PRIVATE: i32 = 0x02;
pub const MAP_FIXED: i32 = 0x10;
pub const MAP_ANONYMOUS: i32 = 0x20;
pub const MAP_NORESERVE: i32 = 0x4000;

pub const CLONE_VM: u64 = 0x0000_0100;
pub const CLONE_THREAD: u64 = 0x0001_0000;

pub const SA_NOCLDSTOP: u64 = 0x0000_0001;
pub const SA_NOCLDWAIT: u64 = 0x0000_0002;
pub const SA_SIGINFO: u64 = 0x0000_0004;
pub const SA_RESTORER: u64 = 0x0400_0000;
pub const SA_ONSTACK: u64 = 0x0800_0000;
pub const SA_RESTART: u64 = 0x1000_0000;
pub const SA_NODEFER: u64 = 0x4000_0000;
pub const SA_RESETHAND: u64 = 0x8000_0000;

pub const SIG_BLOCK: i32 = 0;
pub const SIG_SETMASK: i32 = 2;
pub const SIG_DFL: u64 = 0;
pub const SIG_IGN: u64 = 1;

#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub struct IoVec {
    pub iov_base: u64,
    pub iov_len: usize,
}

pub const CLOCK_MONOTONIC: i32 = 1;

#[derive(Clone, Copy, Debug, Default)]
#[repr(C)]
pub struct Timespec {
    pub tv_sec: i64,
    pub tv_nsec: i64,
}

#[derive(Clone, Copy, Debug, Default)]
#[repr(C)]
pub struct KernelSigaction {
    pub sa_handler: u64,
    pub sa_flags: u64,
    pub sa_restorer: u64,
    pub sa_mask: u64,
}

#[derive(Clone, Copy, Debug, Default)]
#[repr(C)]
pub struct CloneArgs {
    pub flags: u64,
    pub pidfd: u64,
    pub child_tid: u64,
    pub parent_tid: u64,
    pub exit_signal: u64,
    pub stack: u64,
    pub stack_size: u64,
    pub tls: u64,
    pub set_tid: u64,
    pub set_tid_size: u64,
    pub cgroup: u64,
}

#[derive(Clone, Copy, Debug)]
#[repr(C, align(16))]
pub struct SigContext {
    pub fault_address: u64,
    pub regs: [u64; 31],
    pub sp: u64,
    pub pc: u64,
    pub pstate: u64,
    pub reserved: [u8; 4096],
}

#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub struct StackT {
    pub ss_sp: u64,
    pub ss_flags: i32,
    pub _pad: i32,
    pub ss_size: u64,
}

#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub struct UContext {
    pub uc_flags: u64,
    pub uc_link: u64,
    pub uc_stack: StackT,
    pub uc_sigmask: [u64; 16],
    pub uc_mcontext: SigContext,
}

/// Issue a raw Linux AArch64 syscall with 6 arguments.
///
/// # Safety
/// Caller must ensure syscall number and pointer arguments obey the Linux ABI.
#[inline]
pub unsafe fn syscall6(
    num: i64,
    a0: u64,
    a1: u64,
    a2: u64,
    a3: u64,
    a4: u64,
    a5: u64,
) -> i64 {
    let ret: i64;
    // SAFETY: Standard Linux AArch64 `svc #0` ABI; memory clobber accounts for kernel effects.
    unsafe {
        asm!(
            "svc #0",
            in("x8") num,
            inout("x0") a0 => ret,
            in("x1") a1,
            in("x2") a2,
            in("x3") a3,
            in("x4") a4,
            in("x5") a5,
            options(nostack),
        );
    }
    ret
}

#[inline]
pub const fn is_err(r: i64) -> bool {
    r < 0 && r >= -4095
}

#[inline]
pub fn write_stderr(bytes: &[u8]) {
    // SAFETY: `bytes` is a valid readable slice for the duration of `write(2, ...)`.
    let _ = unsafe { syscall6(SYS_WRITE, 2, bytes.as_ptr() as u64, bytes.len() as u64, 0, 0, 0) };
}

pub fn write_stderr_u64(mut v: u64) {
    let mut buf = [0u8; 24];
    let mut i = buf.len();
    if v == 0 {
        i -= 1;
        buf[i] = b'0';
    } else {
        while v > 0 {
            i -= 1;
            buf[i] = b'0' + (v % 10) as u8;
            v /= 10;
        }
    }
    write_stderr(&buf[i..]);
}

/// Linux AArch64 `struct stat` (asm-generic layout, 128 bytes).
#[derive(Clone, Copy, Debug, Default)]
#[repr(C)]
pub struct Stat {
    pub st_dev: u64,
    pub st_ino: u64,
    pub st_mode: u32,
    pub st_nlink: u32,
    pub st_uid: u32,
    pub st_gid: u32,
    pub st_rdev: u64,
    pub _pad1: u64,
    pub st_size: i64,
    pub st_blksize: i32,
    pub _pad2: i32,
    pub st_blocks: i64,
    pub st_atime: i64,
    pub st_atime_nsec: i64,
    pub st_mtime: i64,
    pub st_mtime_nsec: i64,
    pub st_ctime: i64,
    pub st_ctime_nsec: i64,
    pub _unused: [u32; 2],
}

/// # Safety
/// `buf` must be writable for `len` bytes.
#[inline]
pub unsafe fn pread64(fd: i32, buf: *mut u8, len: usize, off: i64) -> i64 {
    // SAFETY: Forwarded directly to `pread64(2)`.
    unsafe { syscall6(SYS_PREAD64, fd as u64, buf as u64, len as u64, off as u64, 0, 0) }
}

/// # Safety
/// `addr..addr+len` must be a valid mapped range.
#[inline]
pub unsafe fn msync(addr: u64, len: usize, flags: i32) -> i64 {
    // SAFETY: Forwarded directly to `msync(2)`.
    unsafe { syscall6(SYS_MSYNC, addr, len as u64, flags as u64, 0, 0, 0) }
}

/// # Safety
/// `set` and `oldset` must be valid 8-byte pointers or null.
#[inline]
pub unsafe fn rt_sigprocmask(how: i32, set: *const u64, oldset: *mut u64) -> i64 {
    // SAFETY: Forwarded directly to `rt_sigprocmask(2)` with 8-byte kernel sigset.
    unsafe { syscall6(SYS_RT_SIGPROCMASK, how as u64, set as u64, oldset as u64, 8, 0, 0) }
}

/// # Safety
/// `local` must be valid for `local.iov_len`; `remote` is validated by the kernel
/// (`-EFAULT` on unreadable guest addresses even with fault signals blocked).
#[inline]
pub unsafe fn process_vm_readv(pid: i32, local: *const IoVec, remote: *const IoVec) -> i64 {
    // SAFETY: Forwarded directly to `process_vm_readv(2)`.
    unsafe { syscall6(SYS_PROCESS_VM_READV, pid as u64, local as u64, 1, remote as u64, 1, 0) }
}

/// # Safety
/// `local` must be valid for `local.iov_len`; `remote` is validated by the kernel
/// (`-EFAULT` on unwritable guest addresses even with fault signals blocked).
#[inline]
pub unsafe fn process_vm_writev(pid: i32, local: *const IoVec, remote: *const IoVec) -> i64 {
    // SAFETY: Forwarded directly to `process_vm_writev(2)`.
    unsafe { syscall6(SYS_PROCESS_VM_WRITEV, pid as u64, local as u64, 1, remote as u64, 1, 0) }
}

/// # Safety
/// Pointer arguments must satisfy `openat(2)`.
#[inline]
pub unsafe fn openat(dirfd: i32, path: *const u8, flags: i32, mode: i32) -> i64 {
    // SAFETY: Forwarded directly to `openat(2)`.
    unsafe { syscall6(SYS_OPENAT, dirfd as u64, path as u64, flags as u64, mode as u64, 0, 0) }
}

/// # Safety
/// `path` must be a valid NUL-terminated C string.
#[inline]
pub unsafe fn faccessat(dirfd: i32, path: *const u8, mode: i32) -> i64 {
    // SAFETY: Forwarded directly to `faccessat(2)`.
    unsafe { syscall6(SYS_FACCESSAT, dirfd as u64, path as u64, mode as u64, 0, 0, 0) }
}

/// # Safety
/// `st` must be writable for `size_of::<Stat>()`.
#[inline]
pub unsafe fn fstat(fd: i32, st: *mut Stat) -> i64 {
    // SAFETY: Forwarded directly to `fstat(2)`.
    unsafe { syscall6(SYS_FSTAT, fd as u64, st as u64, 0, 0, 0, 0) }
}

/// # Safety
/// `path` must be NUL-terminated and `buf` writable for `len` bytes.
#[inline]
pub unsafe fn readlinkat(dirfd: i32, path: *const u8, buf: *mut u8, len: usize) -> i64 {
    // SAFETY: Forwarded directly to `readlinkat(2)`.
    unsafe { syscall6(SYS_READLINKAT, dirfd as u64, path as u64, buf as u64, len as u64, 0, 0) }
}

#[inline]
pub fn fcntl(fd: i32, cmd: i32, arg: u64) -> i64 {
    // SAFETY: `fcntl(2)` with integer `arg` has no memory preconditions.
    unsafe { syscall6(SYS_FCNTL, fd as u64, cmd as u64, arg, 0, 0, 0) }
}

/// # Safety
/// `buf` must be readable for `len` bytes.
#[inline]
pub unsafe fn write(fd: i32, buf: *const u8, len: usize) -> i64 {
    // SAFETY: Forwarded directly to `write(2)`.
    unsafe { syscall6(SYS_WRITE, fd as u64, buf as u64, len as u64, 0, 0, 0) }
}

/// # Safety
/// `name` must be a NUL-terminated C string (at most 15 bytes + NUL used by kernel).
#[inline]
pub unsafe fn set_comm(name: *const u8) {
    // SAFETY: `PR_SET_NAME` reads up to 16 bytes from `name`.
    let _ = unsafe { syscall6(SYS_PRCTL, PR_SET_NAME, name as u64, 0, 0, 0, 0) };
}

/// # Safety
/// `path`, `argv`, and `envp` must satisfy `execve(2)`.
#[inline]
pub unsafe fn execve(path: *const u8, argv: *const *const u8, envp: *const *const u8) -> i64 {
    // SAFETY: Forwarded directly to `execve(2)`.
    unsafe { syscall6(SYS_EXECVE, path as u64, argv as u64, envp as u64, 0, 0, 0) }
}

/// # Safety
/// `addr..addr+len` must be a valid mapping for `munmap(2)`.
#[inline]
pub unsafe fn munmap(addr: u64, len: usize) -> i64 {
    // SAFETY: Forwarded directly to `munmap(2)`.
    unsafe { syscall6(SYS_MUNMAP, addr, len as u64, 0, 0, 0, 0) }
}

#[inline]
pub fn close(fd: i32) -> i64 {
    // SAFETY: Closing a file descriptor has no memory safety requirements.
    unsafe { syscall6(SYS_CLOSE, fd as u64, 0, 0, 0, 0, 0) }
}

#[inline]
pub fn lseek(fd: i32, off: i64, whence: i32) -> i64 {
    // SAFETY: `lseek(2)` only updates kernel file offset.
    unsafe { syscall6(SYS_LSEEK, fd as u64, off as u64, whence as u64, 0, 0, 0) }
}

/// # Safety
/// `buf` must be writable for `len` bytes.
#[inline]
pub unsafe fn read(fd: i32, buf: *mut u8, len: usize) -> i64 {
    // SAFETY: Caller guarantees `buf..buf+len` is writable.
    unsafe { syscall6(SYS_READ, fd as u64, buf as u64, len as u64, 0, 0, 0) }
}

/// # Safety
/// `mmap` address/flags must not overwrite active runtime memory.
#[inline]
pub unsafe fn mmap(addr: u64, len: usize, prot: i32, flags: i32, fd: i32, off: i64) -> i64 {
    // SAFETY: Forwarded directly to `mmap(2)`.
    unsafe {
        syscall6(
            SYS_MMAP,
            addr,
            len as u64,
            prot as u64,
            flags as u64,
            fd as u64,
            off as u64,
        )
    }
}

/// # Safety
/// `addr..addr+len` must be a valid mapping for `mprotect(2)`.
#[inline]
pub unsafe fn mprotect(addr: u64, len: usize, prot: i32) -> i64 {
    // SAFETY: Forwarded directly to `mprotect(2)`.
    unsafe { syscall6(SYS_MPROTECT, addr, len as u64, prot as u64, 0, 0, 0) }
}

/// # Safety
/// Action pointers must be valid or null per `rt_sigaction(2)`.
#[inline]
pub unsafe fn rt_sigaction(
    sig: i32,
    act: *const KernelSigaction,
    oldact: *mut KernelSigaction,
    sigsetsize: usize,
) -> i64 {
    // SAFETY: Forwarded directly to `rt_sigaction(2)`.
    unsafe {
        syscall6(
            SYS_RT_SIGACTION,
            sig as u64,
            act as u64,
            oldact as u64,
            sigsetsize as u64,
            0,
            0,
        )
    }
}

#[inline]
pub fn sched_yield() {
    // SAFETY: `sched_yield(2)` takes no memory arguments.
    let _ = unsafe { syscall6(SYS_SCHED_YIELD, 0, 0, 0, 0, 0, 0) };
}

#[inline]
pub fn clock_gettime(clk: i32) -> Timespec {
    let mut ts = Timespec::default();
    // SAFETY: `&mut ts` is valid writable storage for `Timespec`.
    let _ = unsafe {
        syscall6(
            SYS_CLOCK_GETTIME,
            clk as u64,
            (&raw mut ts) as u64,
            0,
            0,
            0,
            0,
        )
    };
    ts
}

#[inline]
pub fn gettid() -> i32 {
    // SAFETY: `gettid(2)` takes no arguments and cannot fail.
    unsafe { syscall6(SYS_GETTID, 0, 0, 0, 0, 0, 0) as i32 }
}

#[inline]
pub fn getpid() -> i32 {
    // SAFETY: `getpid(2)` takes no arguments and cannot fail.
    unsafe { syscall6(SYS_GETPID, 0, 0, 0, 0, 0, 0) as i32 }
}

#[inline]
pub fn tgkill(pid: i32, tid: i32, sig: i32) -> i64 {
    // SAFETY: `tgkill(2)` takes integer arguments only.
    unsafe { syscall6(SYS_TGKILL, pid as u64, tid as u64, sig as u64, 0, 0, 0) }
}

#[inline]
pub fn exit_group(code: i32) -> ! {
    // SAFETY: `exit_group(2)` terminates the process and never returns.
    unsafe {
        let _ = syscall6(SYS_EXIT_GROUP, code as u64, 0, 0, 0, 0, 0);
        core::hint::unreachable_unchecked()
    }
}

/// # Safety
/// `s` must point to a NUL-terminated C string.
pub unsafe fn cstr_len(s: *const u8) -> usize {
    let mut n = 0usize;
    // SAFETY: Caller guarantees `s` is NUL-terminated.
    while unsafe { *s.add(n) } != 0 {
        n += 1;
    }
    n
}

/// # Safety
/// `s` must point to a NUL-terminated C string.
pub unsafe fn cstr_bytes<'a>(s: *const u8) -> &'a [u8] {
    // SAFETY: Caller guarantees `s` is NUL-terminated.
    let n = unsafe { cstr_len(s) };
    // SAFETY: `s..s+n` is valid and immutable for `'a`.
    unsafe { core::slice::from_raw_parts(s, n) }
}

pub fn parse_u64(bytes: &[u8]) -> u64 {
    let mut v = 0u64;
    for &b in bytes {
        if !b.is_ascii_digit() {
            break;
        }
        v = v.wrapping_mul(10).wrapping_add((b - b'0') as u64);
    }
    v
}

// Freestanding libc intrinsics required by LLVM in `-nostdlib` builds.
#[cfg(feature = "linux-exec")]
mod intrinsics {
    use core::ffi::c_void;

    use super::cstr_len;

    /// # Safety
    /// Standard C `memcpy` contract: non-overlapping valid ranges of `n` bytes.
    #[unsafe(no_mangle)]
    unsafe extern "C" fn memcpy(dst: *mut c_void, src: *const c_void, n: usize) -> *mut c_void {
        let mut d = dst.cast::<u8>();
        let mut s = src.cast::<u8>();
        let mut rem = n;
        if ((d as usize) | (s as usize)) & 7 == 0 {
            let mut dw = d.cast::<u64>();
            let mut sw = s.cast::<u64>();
            while rem >= 8 {
                // SAFETY: Both pointers are 8-byte aligned and valid for `rem >= 8` bytes.
                unsafe {
                    *dw = *sw;
                    dw = dw.add(1);
                    sw = sw.add(1);
                }
                rem -= 8;
            }
            d = dw.cast::<u8>();
            s = sw.cast::<u8>();
        }
        while rem > 0 {
            // SAFETY: Valid for remaining `rem` bytes.
            unsafe {
                *d = *s;
                d = d.add(1);
                s = s.add(1);
            }
            rem -= 1;
        }
        dst
    }

    /// # Safety
    /// Standard C `memmove` contract: valid ranges of `n` bytes (may overlap).
    #[unsafe(no_mangle)]
    unsafe extern "C" fn memmove(dst: *mut c_void, src: *const c_void, n: usize) -> *mut c_void {
        let d = dst.cast::<u8>();
        let s = src.cast::<u8>();
        if (d as usize) <= (s as usize) {
            let mut i = 0usize;
            while i < n {
                // SAFETY: Copying forward is safe when `dst <= src`.
                unsafe {
                    *d.add(i) = *s.add(i);
                }
                i += 1;
            }
        } else {
            let mut i = n;
            while i > 0 {
                i -= 1;
                // SAFETY: Copying backward is safe when `dst > src`.
                unsafe {
                    *d.add(i) = *s.add(i);
                }
            }
        }
        dst
    }

    /// # Safety
    /// Standard C `memset` contract: `dst..dst+n` is valid writable memory.
    #[unsafe(no_mangle)]
    unsafe extern "C" fn memset(dst: *mut c_void, c: i32, n: usize) -> *mut c_void {
        let mut d = dst.cast::<u8>();
        let b = c as u8;
        let mut rem = n;
        while rem > 0 && (d as usize) & 7 != 0 {
            // SAFETY: Caller guarantees `dst..dst+n` is writable.
            unsafe {
                *d = b;
                d = d.add(1);
            }
            rem -= 1;
        }
        let word = u64::from_ne_bytes([b; 8]);
        let mut dw = d.cast::<u64>();
        while rem >= 8 {
            // SAFETY: `dw` is 8-byte aligned and valid for `rem >= 8` bytes.
            unsafe {
                *dw = word;
                dw = dw.add(1);
            }
            rem -= 8;
        }
        d = dw.cast::<u8>();
        while rem > 0 {
            // SAFETY: Valid for remaining `rem` bytes.
            unsafe {
                *d = b;
                d = d.add(1);
            }
            rem -= 1;
        }
        dst
    }

    /// # Safety
    /// Standard C `memcmp` contract: `a..a+n` and `b..b+n` are valid readable memory.
    #[unsafe(no_mangle)]
    unsafe extern "C" fn memcmp(a: *const c_void, b: *const c_void, n: usize) -> i32 {
        let pa = a.cast::<u8>();
        let pb = b.cast::<u8>();
        let mut i = 0usize;
        while i < n {
            // SAFETY: Caller guarantees `a..a+n` and `b..b+n` are readable.
            let (x, y) = unsafe { (*pa.add(i), *pb.add(i)) };
            if x != y {
                return i32::from(x) - i32::from(y);
            }
            i += 1;
        }
        0
    }

    /// # Safety
    /// Standard C `strlen` contract: `s` is NUL-terminated.
    #[unsafe(no_mangle)]
    unsafe extern "C" fn strlen(s: *const u8) -> usize {
        // SAFETY: Forwarded directly to `cstr_len`.
        unsafe { cstr_len(s) }
    }
}
