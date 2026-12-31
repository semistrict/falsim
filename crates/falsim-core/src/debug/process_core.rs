//! A private ELF64 Linux process core for offline runtime readers. Share the
//! thread and register view used by the interactive debugger, including tasks
//! sleeping in the kernel. Never fill unreadable pages with invented values.

use super::*;
use anyhow::ensure;
use std::fs::File;
use std::io::{Seek, SeekFrom, Write};
use std::os::unix::fs::{FileExt, OpenOptionsExt};
use std::path::Path;

const PAGE: u64 = 4096;
const MAX_SEGMENTS: usize = 65534;
const MAX_BYTES: u64 = 4 << 30;

#[derive(Clone, Copy, PartialEq)]
pub(crate) enum CoreMappings {
    ResidentOnly,
    Named,
    HotSpot,
}

impl CoreMappings {
    fn segment_flags(self, permissions: u64) -> u64 {
        // Linux libsaproc read_lib_segments replaces matching PT_LOADs with
        // the host library, even for a modified page. Mark our resident
        // segments with an OS-specific ELF flag so it keeps the core bytes.
        // The read, write and execute bits still describe the guest mapping.
        const RESIDENT: u64 = 1 << 20;
        match self {
            Self::HotSpot => permissions | RESIDENT,
            Self::Named | Self::ResidentOnly => permissions,
        }
    }

    fn library(self, path: &str, flags: u64) -> Option<File> {
        // HotSpot's ELF loader conflicts with sparse copies of library text.
        // Leave only verified clean pages for it to reconstruct.
        if self != Self::HotSpot || flags & 2 != 0 || !path.starts_with('/') {
            return None;
        }
        let name = path.rsplit('/').next()?;
        if !name.ends_with(".so") && !name.contains(".so.") {
            return None;
        }
        let file = File::options()
            .read(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(path)
            .ok()?;
        if !file.metadata().ok()?.is_file() {
            return None;
        }
        let mut magic = [0; 4];
        file.read_exact_at(&mut magic, 0).ok()?;
        (magic == *b"\x7fELF").then_some(file)
    }
}

fn clean_page(file: &File, offset: u64, page: &[u8]) -> bool {
    let mut original = [0; PAGE as usize];
    file.read_exact_at(&mut original, offset).is_ok() && original == page
}

fn words(out: &mut Vec<u8>, values: &[u64]) {
    for value in values {
        out.extend(value.to_le_bytes());
    }
}

fn note(out: &mut Vec<u8>, kind: u32, bytes: &[u8]) {
    out.extend(5u32.to_le_bytes());
    out.extend((bytes.len() as u32).to_le_bytes());
    out.extend(kind.to_le_bytes());
    out.extend(b"CORE\0\0\0\0");
    out.extend(bytes);
    out.resize(out.len().next_multiple_of(4), 0);
}

#[cfg(target_arch = "x86_64")]
const ARCH: u16 = 62;
#[cfg(target_arch = "aarch64")]
const ARCH: u16 = 183;

impl Debuggee<'_> {
    fn status(&mut self, tid: Tid) -> Result<Vec<u8>> {
        let mut status = vec![0; 112];
        status[32..36].copy_from_slice(&(tid.get() as u32).to_le_bytes());
        let mut regs = Default::default();
        self.read_registers(&mut regs, tid)
            .map_err(|_| anyhow::anyhow!("cannot read user registers for thread {tid}"))?;
        #[cfg(target_arch = "x86_64")]
        {
            // Linux elf_gregset_t follows user_regs_struct, unlike the GDB packet.
            let r = regs.core.regs;
            let s = regs.core.segments;
            words(
                &mut status,
                &[
                    r[15],
                    r[14],
                    r[13],
                    r[12],
                    r[6],
                    r[1],
                    r[11],
                    r[10],
                    r[9],
                    r[8],
                    r[0],
                    r[2],
                    r[3],
                    r[4],
                    r[5],
                    regs.orig_rax.unwrap_or(u64::MAX),
                    regs.core.rip,
                    s.cs.into(),
                    regs.core.eflags.into(),
                    r[7],
                    s.ss.into(),
                    regs.fs_base.unwrap_or_default(),
                    regs.gs_base.unwrap_or_default(),
                    s.ds.into(),
                    s.es.into(),
                    s.fs.into(),
                    s.gs.into(),
                ],
            );
        }
        #[cfg(target_arch = "aarch64")]
        {
            words(&mut status, &regs.x);
            words(&mut status, &[regs.sp, regs.pc, regs.cpsr.into()]);
        }
        // pr_fpvalid and trailing alignment.
        status.extend([0; 8]);
        Ok(status)
    }

    pub(crate) fn process_core(
        &mut self,
        path: &Path,
        maps: &str,
        auxv: &[u8],
        mappings: CoreMappings,
    ) -> Result<()> {
        let pid = self.process.context("a process is required")?;
        let space = self.space.context("process has no address space")?;
        let mut notes = Vec::new();
        let mut threads = self.read_threads()?;
        threads.retain(|t| t.tid != cpu_tid());
        ensure!(!threads.is_empty(), "no threads found for pid {pid}");
        threads.sort_by_key(|t| t.tid.get() != pid as usize);
        let mut info = [0u8; 136];
        info[24..28].copy_from_slice(&pid.to_le_bytes());
        let name = threads[0].name.as_bytes();
        let n = name.len().min(15);
        info[40..40 + n].copy_from_slice(&name[..n]);
        note(&mut notes, 3, &info);
        for thread in threads {
            note(&mut notes, 1, &self.status(thread.tid)?);
        }
        ensure!(
            !auxv.is_empty() && auxv.len().is_multiple_of(16),
            "invalid process auxiliary vector"
        );
        note(&mut notes, 6, auxv);

        let mut file = File::options()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)?;
        // Reserve a sparse prefix so the segment table can be finalized
        // after a single walk of the resident pages.
        let mut offset = (64 + 56 * MAX_SEGMENTS as u64).next_multiple_of(PAGE);
        file.seek(SeekFrom::Start(offset))?;
        let mut segments: Vec<Load> = vec![];
        let mut files = vec![];
        let mut names = vec![];
        let mut scanned = 0u64;
        for line in maps.lines() {
            let region = crate::maps::region(line).context("invalid process map")?;
            let crate::maps::Region {
                start,
                end,
                offset: mapped,
                flags,
                path,
            } = region;
            ensure!(
                start < end && start.is_multiple_of(PAGE) && end.is_multiple_of(PAGE),
                "invalid process map bounds"
            );
            // The Go debugger treats every NT_FILE range as backed by the executable.
            // Do not supply those fallbacks to a resident-only reader.
            if mappings != CoreMappings::ResidentOnly && path.starts_with('/') {
                words(&mut files, &[start, end, mapped / PAGE]);
                names.extend(path.as_bytes());
                names.push(0u8);
            }
            if flags == 0 || start >= USER_END {
                continue;
            }
            ensure!(end <= USER_END, "process mapping crosses user space");
            scanned = scanned
                .checked_add(end - start)
                .context("process map overflow")?;
            ensure!(
                scanned <= MAX_BYTES,
                "readable process mappings exceed 4 GiB"
            );
            let mut page = [0u8; PAGE as usize];
            let library = mappings.library(path, flags);
            let flags = mappings.segment_flags(flags);
            for address in (start..end).step_by(PAGE as usize) {
                let read = self.machine.read_virtual_in(space, address, &mut page)?;
                if read == 0 {
                    continue;
                }
                ensure!(read == page.len(), "partial process page at {address:#x}");
                if let Some(lib) = &library
                    && let Some(pos) = mapped.checked_add(address - start)
                    && clean_page(lib, pos, &page)
                {
                    continue;
                }
                if let Some(last) = segments.last_mut()
                    && address != start
                    && last.start + last.len == address
                {
                    last.len += PAGE;
                } else {
                    ensure!(
                        segments.len() + 1 < MAX_SEGMENTS,
                        "too many process segments"
                    );
                    segments.push(Load {
                        start: address,
                        offset,
                        len: PAGE,
                        flags,
                    });
                }
                file.write_all(&page)?;
                offset += PAGE;
            }
        }
        ensure!(!segments.is_empty(), "no resident pages");
        let mut desc = Vec::new();
        words(&mut desc, &[(files.len() / 24) as u64, PAGE]);
        desc.extend(files);
        desc.extend(names);
        if mappings != CoreMappings::ResidentOnly {
            note(&mut notes, 0x46494c45, &desc);
        }
        file.write_all(&notes)?;
        let mut header = Vec::from(*b"\x7fELF\x02\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00");
        header.extend(4u16.to_le_bytes());
        header.extend(ARCH.to_le_bytes());
        header.extend(1u32.to_le_bytes());
        words(&mut header, &[0, 64, 0]);
        header.extend(0u32.to_le_bytes());
        for value in [64u16, 56, (segments.len() + 1) as u16, 0, 0, 0] {
            header.extend(value.to_le_bytes());
        }
        let len = notes.len() as u64;
        words(&mut header, &[4, offset, 0, 0, len, 0, 4]);
        for seg in segments {
            words(
                &mut header,
                &[
                    1 | (seg.flags << 32),
                    seg.offset,
                    seg.start,
                    0,
                    seg.len,
                    seg.len,
                    PAGE,
                ],
            );
        }
        file.rewind()?;
        file.write_all(&header)?;
        file.flush()?;
        Ok(())
    }
}

struct Load {
    start: u64,
    offset: u64,
    len: u64,
    flags: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_hotspot_can_omit_verified_library_pages() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("ledger.so");
        let mut page = [0; PAGE as usize];
        page[..4].copy_from_slice(b"\x7fELF");
        std::fs::write(&path, page)?;
        let name = path.to_str().unwrap();
        assert!(CoreMappings::ResidentOnly.library(name, 4).is_none());
        assert!(CoreMappings::Named.library(name, 4).is_none());
        assert!(CoreMappings::HotSpot.library(name, 6).is_none());
        let lib = CoreMappings::HotSpot.library(name, 4).unwrap();
        assert!(clean_page(&lib, 0, &page));
        assert!(!clean_page(&lib, PAGE, &page));
        page[0] = 42;
        assert!(!clean_page(&lib, 0, &page));
        Ok(())
    }

    #[test]
    fn hotspot_segments_retain_guest_permissions_and_prevent_library_substitution() {
        for flags in 1..=7 {
            let marked = CoreMappings::HotSpot.segment_flags(flags);
            assert_eq!(marked & 7, flags);
            assert_ne!(marked, flags);
            assert_eq!(CoreMappings::ResidentOnly.segment_flags(flags), flags);
            assert_eq!(CoreMappings::Named.segment_flags(flags), flags);
        }
    }
}
