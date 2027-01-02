use super::{Mapping, PAGE_SIZE, WORD_BITS};
use anyhow::{Context, Result, ensure};
use std::collections::HashMap;
use std::fs::File;
use std::os::fd::AsRawFd;
use std::os::unix::fs::FileExt;
use std::ptr::NonNull;
use std::sync::{Arc, Mutex};

/// Read-only snapshot pages shared only by descendants of one decoded fork.
/// Different nodes build in parallel. Concurrent siblings wait for the first
/// successful image of their exact RAM layout.
#[derive(Debug, Default)]
pub struct ForkImages {
    images: Mutex<HashMap<blake3::Hash, ImageSlot>>,
}

type ImageSlot = Arc<Mutex<Option<Arc<RamImage>>>>;

#[derive(Debug)]
pub(crate) struct RamImage {
    file: File,
    pub(crate) bytes: memmap2::Mmap,
}

pub struct ForkPages<'a> {
    pub pages: &'a (dyn Pages + Sync),
    pub images: &'a ForkImages,
}

impl Pages for ForkPages<'_> {
    fn put_all(&mut self, _: &[&[u8]]) -> Result<Vec<[u8; 32]>> {
        anyhow::bail!("fork pages are read-only")
    }

    fn get(&self, hash: &[u8; 32], out: &mut [u8]) -> Result<()> {
        self.pages.get(hash, out)
    }

    fn get_many(&self, requests: &mut [(&[u8; 32], &mut [u8])]) -> Result<()> {
        self.pages.get_many(requests)
    }

    fn store_path(&self) -> Option<&std::path::Path> {
        self.pages.store_path()
    }

    fn hash_only(&self) -> bool {
        self.pages.hash_only()
    }

    fn fork_images(&self) -> Option<&ForkImages> {
        Some(self.images)
    }
}

impl std::fmt::Debug for ForkPages<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ForkPages").finish_non_exhaustive()
    }
}

impl ForkImages {
    pub(crate) fn image(
        &self,
        len: usize,
        restored: &[(u32, &[u8; 32])],
        pages: &(dyn Pages + Sync),
    ) -> Result<Arc<RamImage>> {
        let mut hash = blake3::Hasher::new();
        hash.update(&len.to_le_bytes());
        for &(page, digest) in restored {
            hash.update(&page.to_le_bytes());
            hash.update(digest);
        }
        let slot = self
            .images
            .lock()
            .map_err(|_| anyhow::anyhow!("fork image table poisoned"))?
            .entry(hash.finalize())
            .or_default()
            .clone();
        let mut guard = slot
            .lock()
            .map_err(|_| anyhow::anyhow!("fork image poisoned"))?;
        if let Some(image) = guard.as_ref() {
            return Ok(image.clone());
        }
        let image = Arc::new(RamImage::build(len, restored, pages)?);
        *guard = Some(image.clone());
        Ok(image)
    }
}

impl RamImage {
    fn build(
        len: usize,
        restored: &[(u32, &[u8; 32])],
        pages: &(dyn Pages + Sync),
    ) -> Result<Self> {
        #[cfg(target_os = "linux")]
        let file = {
            use rustix::fs::{MemfdFlags, memfd_create};
            File::from(memfd_create(
                "falsim-fork",
                MemfdFlags::CLOEXEC | MemfdFlags::ALLOW_SEALING,
            )?)
        };
        #[cfg(not(target_os = "linux"))]
        let file = tempfile::tempfile()?;
        file.set_len(len as u64)?;
        // Sparse writes leave zero pages as holes. Write through the fd so
        // running out of backing space yields an error instead of SIGBUS.
        let threads = std::thread::available_parallelism()
            .map_or(1, usize::from)
            .min(16)
            .min(restored.len().div_ceil(4096))
            .max(1);
        std::thread::scope(|scope| -> Result<()> {
            let mut readers = Vec::new();
            for part in restored.chunks(restored.len().div_ceil(threads).max(1)) {
                let file = &file;
                readers.push(scope.spawn(move || -> Result<()> {
                    let mut buf = vec![0; 256 * PAGE_SIZE];
                    for batch in part.chunks(256) {
                        let bytes = &mut buf[..batch.len() * PAGE_SIZE];
                        {
                            let (chunks, _) = bytes.as_chunks_mut::<PAGE_SIZE>();
                            let mut reqs: Vec<(&[u8; 32], &mut [u8])> = batch
                                .iter()
                                .zip(chunks.iter_mut())
                                .map(|((_, hash), out)| (*hash, out.as_mut_slice()))
                                .collect();
                            pages.get_many(&mut reqs)?;
                        }
                        let mut offset_in_buf = 0usize;
                        for run in batch.chunk_by(|a, b| a.0.checked_add(1) == Some(b.0)) {
                            let start = run[0].0 as usize * PAGE_SIZE;
                            let run_len = run.len() * PAGE_SIZE;
                            ensure!(start + run_len <= len, "fork page outside RAM");
                            file.write_all_at(
                                &bytes[offset_in_buf..offset_in_buf + run_len],
                                start as u64,
                            )?;
                            offset_in_buf += run_len;
                        }
                    }
                    Ok(())
                }));
            }
            for reader in readers {
                reader
                    .join()
                    .map_err(|_| anyhow::anyhow!("fork image reader panicked"))??;
            }
            Ok(())
        })?;
        #[cfg(target_os = "linux")]
        {
            use rustix::fs::{SealFlags, fcntl_add_seals};
            fcntl_add_seals(
                &file,
                SealFlags::GROW | SealFlags::SHRINK | SealFlags::WRITE | SealFlags::SEAL,
            )?;
        }
        // SAFETY: this anonymous file is private, complete and never written
        // again. All writable mappings use MAP_PRIVATE.
        let bytes = unsafe { memmap2::Mmap::map(&file)? };
        Ok(Self { file, bytes })
    }
}

impl Mapping {
    pub(crate) fn for_machine(len: usize, image: Option<&RamImage>) -> Result<Self> {
        let Some(image) = image else {
            return Self::anonymous(len);
        };
        ensure!(len == image.bytes.len(), "fork RAM length mismatch");
        // SAFETY: fresh private mapping of the immutable image. The kernel
        // retains the backing object until Mapping drops the entire range.
        let ptr = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE,
                image.file.as_raw_fd(),
                0,
            )
        };
        if ptr == libc::MAP_FAILED {
            return Err(std::io::Error::last_os_error()).context("mapping fork RAM");
        }
        Ok(Self {
            ptr: NonNull::new(ptr.cast()).context("null fork RAM mapping")?,
            len,
            written: vec![0; len.div_ceil(PAGE_SIZE).div_ceil(WORD_BITS)],
        })
    }
}

/// Where keyframe pages go: a content-addressed page store.
pub trait Pages {
    /// Stores pages and returns their hashes, in order: the zero hash for
    /// a page of zeros, which needs storing nowhere. A keyframe puts many
    /// pages at once, so a store can spread them over threads.
    fn put_all(&mut self, pages: &[&[u8]]) -> Result<Vec<[u8; 32]>>;
    /// Reads the page with this hash into `out`.
    fn get(&self, hash: &[u8; 32], out: &mut [u8]) -> Result<()>;
    /// Reads a batch of `(hash, out)` pages. Store-backed implementations
    /// override this to coalesce sequential pack I/O and avoid per-page locking.
    fn get_many(&self, requests: &mut [(&[u8; 32], &mut [u8])]) -> Result<()> {
        for (hash, out) in requests.iter_mut() {
            self.get(hash, out)?;
        }
        Ok(())
    }
    /// Optional path to a `falsim-store` directory backing these pages.
    /// Cluster workers can open it directly in parallel instead of copying raw
    /// page bytes across IPC channels.
    fn store_path(&self) -> Option<&std::path::Path> {
        None
    }
    /// True when `put_all` only hashes pages with `falsim_store::Store::hash_all`
    /// without persisting page bytes. Cluster workers can then hash guest RAM
    /// in place instead of copying raw pages across IPC channels.
    fn hash_only(&self) -> bool {
        false
    }
    fn fork_images(&self) -> Option<&ForkImages> {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct Reads(AtomicUsize);
    impl Pages for Reads {
        fn put_all(&mut self, _: &[&[u8]]) -> Result<Vec<[u8; 32]>> {
            unreachable!()
        }
        fn get(&self, hash: &[u8; 32], out: &mut [u8]) -> Result<()> {
            let n = self.0.fetch_add(1, Ordering::SeqCst);
            ensure!(n != 1, "injected second page failure");
            out.fill(hash[0]);
            Ok(())
        }
    }

    #[test]
    fn siblings_share_only_complete_images_and_preserve_sparse_pages() -> Result<()> {
        let cache = ForkImages::default();
        let reads = Reads(AtomicUsize::new(0));
        let len = 8 * PAGE_SIZE;
        let pages = [(1, &[3; 32]), (7, &[4; 32])];
        assert!(cache.image(len, &pages, &reads).is_err());
        std::thread::scope(|scope| {
            let mut workers = Vec::new();
            for _ in 1..=4 {
                workers.push(scope.spawn(|| cache.image(len, &pages, &reads)));
            }
            let mut children = Vec::new();
            for worker in workers {
                let image = worker.join().unwrap()?;
                let mut child = Mapping::for_machine(len, Some(&image))?;
                assert_eq!(child.as_slice()[PAGE_SIZE], 3);
                assert_eq!(child.as_slice()[7 * PAGE_SIZE], 4);
                assert_eq!(child.as_slice()[6 * PAGE_SIZE], 0);
                child.as_mut_slice().fill(99);
                assert_eq!(image.bytes[PAGE_SIZE], 3);
                children.push(child);
            }
            Ok::<_, anyhow::Error>(())
        })?;
        assert_eq!(reads.0.load(Ordering::SeqCst), 4);
        let moved = cache.image(len, &[(2, &[3; 32]), (7, &[4; 32])], &reads)?;
        assert_eq!(moved.bytes[PAGE_SIZE], 0);
        assert_eq!(moved.bytes[2 * PAGE_SIZE], 3);
        assert!(Mapping::for_machine(len / 2, Some(&moved)).is_err());
        assert!(cache.image(len, &[(8, &[3; 32])], &reads).is_err());
        Ok(())
    }
}
