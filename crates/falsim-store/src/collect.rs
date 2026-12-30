use super::*;
/// Whether `Collector::collect` changes the store.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Act {
    /// Only count what would go.
    DryRun,
    Remove,
}

/// What a collection removed, or would.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Collected {
    /// Index entries dropped: one for each page that is not kept, and one
    /// for each second copy of a kept page that two writers both stored.
    pub pages: u64,
    /// How many bytes smaller the store is on disk afterwards.
    pub bytes: u64,
}

/// A pack on disk: its number, its size, and how many of its bytes hold
/// pages a collection keeps.
struct PackUse {
    id: u32,
    size: u64,
    kept: u64,
}

impl PackUse {
    /// Bytes of the pack that hold no kept page: removed pages, second
    /// copies, and what a crash left past the last entry.
    fn dead(&self) -> u64 {
        self.size.saturating_sub(self.kept)
    }
}

/// A store held by one process alone, which may remove pages from it. It
/// holds the store's lock exclusively, so a store opened meanwhile waits
/// for it to be dropped.
#[derive(Debug)]
pub struct Collector {
    layout: Layout,
    _lock: LockFile,
}

impl Collector {
    pub fn lock(dir: &Path) -> Result<Option<Self>> {
        let layout = Layout::new(dir)?;
        let lock = layout.lock()?;
        match lock.try_lock() {
            Ok(()) => Ok(Some(Self {
                layout,
                _lock: lock,
            })),
            Err(fs::TryLockError::WouldBlock) => Ok(None),
            Err(fs::TryLockError::Error(e)) => Err(e.into()),
        }
    }

    /// Rewrite mixed packs before committing the new locations. Only a
    /// successful commit permits unlinking the original packs.
    pub fn collect(&self, live: &PageSet, act: Act) -> Result<Collected> {
        let index = catalog::open(&self.layout, false)?;
        let mut kept_bytes = HashMap::new();
        let mut dropped = 0;
        for (hash, loc) in &index.pages {
            if live.contains(hash) {
                *kept_bytes.entry(loc.pack).or_insert(0u64) += u64::from(loc.len);
            } else {
                dropped += 1;
            }
        }
        let mut packs = Vec::new();
        for id in self.layout.pack_ids()? {
            let size = fs::metadata(self.layout.pack(id))?.len();
            let kept = kept_bytes.get(&id).copied().unwrap_or_default();
            if size < kept {
                bail!("invalid retained size for pack {id}");
            }
            packs.push(PackUse { id, size, kept });
        }
        let from: Vec<_> = packs
            .iter()
            .filter(|p| p.dead() > 0 || p.size == 0)
            .map(|p| p.id)
            .collect();
        let result = Collected {
            pages: dropped,
            bytes: packs.iter().map(PackUse::dead).sum(),
        };
        if act == Act::DryRun || from.is_empty() {
            return Ok(result);
        }
        let mut moving: Vec<_> = index
            .pages
            .into_iter()
            .filter(|(hash, loc)| live.contains(hash) && from.binary_search(&loc.pack).is_ok())
            .collect();
        moving.sort_unstable_by_key(|(_, loc)| (loc.pack, loc.offset));
        let next = packs
            .last()
            .context("missing source pack")?
            .id
            .checked_add(1)
            .context("pack id overflow")?;
        let mut conn = catalog::connect(&self.layout.db, "rw")?;
        conn.immediate_transaction::<_, anyhow::Error, _>(|conn| {
            catalog::forget_packs(conn, &from)?;
            let mut writer = PackWriter::new(&self.layout, conn, next);
            let mut source = None;
            let mut buf = Vec::new();
            for (hash, loc) in moving {
                if source.as_ref().is_none_or(|(id, _)| *id != loc.pack) {
                    source = Some((loc.pack, File::open(self.layout.pack(loc.pack))?));
                }
                let (_, file) = source.as_ref().expect("source pack opened");
                buf.resize(loc.len as usize, 0);
                file.read_exact_at(&mut buf, loc.offset)?;
                writer.append(hash, &buf, loc.raw)?;
            }
            writer.finish()?;
            Ok(())
        })?;
        for id in from {
            fs::remove_file(self.layout.pack(id))?;
        }
        Ok(result)
    }
}
