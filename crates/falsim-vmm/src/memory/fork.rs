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

fn ram_layout_key(len: usize, restored: &[(u32, &[u8; 32])]) -> blake3::Hash {
    let mut hash = blake3::Hasher::new();
    hash.update(&len.to_le_bytes());
    for &(page, digest) in restored {
        hash.update(&page.to_le_bytes());
        hash.update(digest);
    }
    hash.finalize()
}

/// Guest RAM length and sorted non-zero `(page_index, blake3_hash)` entries for
/// preloading into [`ForkImages`].
pub type ForkRamLayout<'a> = (usize, Vec<(u32, &'a [u8; 32])>);

type PendingForkImage<'a> = (blake3::Hash, usize, &'a [(u32, &'a [u8; 32])]);

impl ForkImages {
    /// Preloads multiple guest RAM layouts into this cache by fetching each
    /// unique page hash once across all layouts via `pages.get_many`, then
    /// building every distinct layout's sealed [`RamImage`] in parallel.
    pub fn preload_many(
        &self,
        layouts: &[ForkRamLayout<'_>],
        pages: &(dyn Pages + Sync),
    ) -> Result<()> {
        if layouts.is_empty() {
            return Ok(());
        }
        let mut unique_index: HashMap<[u8; 32], usize> = HashMap::new();
        let mut unique_hashes: Vec<[u8; 32]> = Vec::new();
        let mut seen_keys = std::collections::HashSet::new();
        let mut pending: Vec<PendingForkImage<'_>> = Vec::new();
        for (len, restored) in layouts {
            let key = ram_layout_key(*len, restored);
            if !seen_keys.insert(key) {
                continue;
            }
            let slot = self
                .images
                .lock()
                .map_err(|_| anyhow::anyhow!("fork image table poisoned"))?
                .entry(key)
                .or_default()
                .clone();
            if slot
                .lock()
                .map_err(|_| anyhow::anyhow!("fork image poisoned"))?
                .is_some()
            {
                continue;
            }
            for &(_, hash) in restored {
                if !unique_index.contains_key(hash) {
                    let pos = unique_hashes.len();
                    unique_index.insert(*hash, pos);
                    unique_hashes.push(*hash);
                }
            }
            pending.push((key, *len, restored.as_slice()));
        }
        if pending.is_empty() {
            return Ok(());
        }
        // Fetch and decompress every unique page across the entire cluster once.
        let mut page_buf = vec![0u8; unique_hashes.len() * PAGE_SIZE];
        {
            let (chunks, _) = page_buf.as_chunks_mut::<PAGE_SIZE>();
            let mut reqs: Vec<(&[u8; 32], &mut [u8])> = unique_hashes
                .iter()
                .zip(chunks.iter_mut())
                .map(|(h, out)| (h, out.as_mut_slice()))
                .collect();
            pages.get_many(&mut reqs)?;
        }
        // Build every distinct layout's sealed backing image in parallel from
        // the in-memory deduplicated page buffer, then commit into the cache.
        let built: Vec<(blake3::Hash, Arc<RamImage>)> = if pending.len() == 1 {
            let (key, len, restored) = pending[0];
            let img = RamImage::build_from_dedup(len, restored, &unique_index, &page_buf)?;
            vec![(key, Arc::new(img))]
        } else {
            std::thread::scope(|scope| -> Result<Vec<(blake3::Hash, Arc<RamImage>)>> {
                let handles: Vec<_> = pending
                    .iter()
                    .map(|&(key, len, restored)| {
                        let unique_index = &unique_index;
                        let page_buf = &page_buf;
                        scope.spawn(move || -> Result<(blake3::Hash, Arc<RamImage>)> {
                            let img =
                                RamImage::build_from_dedup(len, restored, unique_index, page_buf)?;
                            Ok((key, Arc::new(img)))
                        })
                    })
                    .collect();
                let mut out = Vec::with_capacity(handles.len());
                for handle in handles {
                    out.push(
                        handle
                            .join()
                            .map_err(|_| anyhow::anyhow!("fork image preload worker panicked"))??,
                    );
                }
                Ok(out)
            })?
        };
        for (key, image) in built {
            let slot = self
                .images
                .lock()
                .map_err(|_| anyhow::anyhow!("fork image table poisoned"))?
                .entry(key)
                .or_default()
                .clone();
            let mut guard = slot
                .lock()
                .map_err(|_| anyhow::anyhow!("fork image poisoned"))?;
            if guard.is_none() {
                *guard = Some(image);
            }
        }
        Ok(())
    }

    pub(crate) fn image(
        &self,
        len: usize,
        restored: &[(u32, &[u8; 32])],
        pages: &(dyn Pages + Sync),
    ) -> Result<Arc<RamImage>> {
        let slot = self
            .images
            .lock()
            .map_err(|_| anyhow::anyhow!("fork image table poisoned"))?
            .entry(ram_layout_key(len, restored))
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
    fn create_backing(len: usize) -> Result<File> {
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
        Ok(file)
    }

    fn seal_and_map(file: File) -> Result<Self> {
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

    fn build_from_dedup(
        len: usize,
        restored: &[(u32, &[u8; 32])],
        unique_index: &HashMap<[u8; 32], usize>,
        page_buf: &[u8],
    ) -> Result<Self> {
        let file = Self::create_backing(len)?;
        let mut stage = Vec::with_capacity(256 * PAGE_SIZE);
        for run in restored.chunk_by(|a, b| a.0.checked_add(1) == Some(b.0)) {
            let mut offset = 0usize;
            while offset < run.len() {
                let batch = &run[offset..(offset + 256).min(run.len())];
                let start = batch[0].0 as usize * PAGE_SIZE;
                let run_len = batch.len() * PAGE_SIZE;
                ensure!(start + run_len <= len, "fork page outside RAM");
                stage.clear();
                for &(_, hash) in batch {
                    let idx = *unique_index
                        .get(hash)
                        .context("missing deduplicated fork page")?;
                    let off = idx * PAGE_SIZE;
                    stage.extend_from_slice(&page_buf[off..off + PAGE_SIZE]);
                }
                file.write_all_at(&stage, start as u64)?;
                offset += batch.len();
            }
        }
        Self::seal_and_map(file)
    }

    fn build(
        len: usize,
        restored: &[(u32, &[u8; 32])],
        pages: &(dyn Pages + Sync),
    ) -> Result<Self> {
        let file = Self::create_backing(len)?;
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
        Self::seal_and_map(file)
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

    #[test]
    fn preload_many_deduplicates_shared_pages_across_layouts() -> Result<()> {
        struct CountingPages(AtomicUsize);
        impl Pages for CountingPages {
            fn put_all(&mut self, _: &[&[u8]]) -> Result<Vec<[u8; 32]>> {
                unreachable!()
            }
            fn get(&self, hash: &[u8; 32], out: &mut [u8]) -> Result<()> {
                self.0.fetch_add(1, Ordering::SeqCst);
                out.fill(hash[0]);
                Ok(())
            }
        }
        let pages = CountingPages(AtomicUsize::new(0));
        let cache = ForkImages::default();
        let len = 8 * PAGE_SIZE;
        let h_shared = [0x11; 32];
        let h_a = [0x22; 32];
        let h_b = [0x33; 32];
        let layout_a = vec![(1, &h_shared), (2, &h_a)];
        let layout_b = vec![(1, &h_shared), (5, &h_b)];
        cache.preload_many(&[(len, layout_a.clone()), (len, layout_b.clone())], &pages)?;
        // Three unique hashes fetched once across both layouts (4 page refs).
        assert_eq!(pages.0.load(Ordering::SeqCst), 3);

        // Subsequent `image()` lookups hit the preloaded cache with zero reads.
        let img_a = cache.image(len, &layout_a, &pages)?;
        let img_b = cache.image(len, &layout_b, &pages)?;
        assert_eq!(pages.0.load(Ordering::SeqCst), 3);
        assert_eq!(img_a.bytes[PAGE_SIZE], 0x11);
        assert_eq!(img_a.bytes[2 * PAGE_SIZE], 0x22);
        assert_eq!(img_a.bytes[5 * PAGE_SIZE], 0);
        assert_eq!(img_b.bytes[PAGE_SIZE], 0x11);
        assert_eq!(img_b.bytes[2 * PAGE_SIZE], 0);
        assert_eq!(img_b.bytes[5 * PAGE_SIZE], 0x33);

        // Out-of-bounds page fails closed without inserting partial entries.
        let bad_cache = ForkImages::default();
        assert!(
            bad_cache
                .preload_many(&[(len, vec![(8, &h_shared)])], &pages)
                .is_err()
        );
        Ok(())
    }
}
