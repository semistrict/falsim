use super::*;
use diesel::sqlite::SqliteConnection;
use std::io::BufWriter;

/// Workers receive the pack path. Keep its inverse here so every worker
/// opens the same database, including during a staged snapshot export.
#[derive(Debug)]
pub(crate) struct Layout {
    pub dir: PathBuf,
    pub db: PathBuf,
    pub packs: PathBuf,
}

impl Layout {
    pub(crate) fn new(dir: &Path) -> Result<Self> {
        let (db, packs) = if dir.file_name().is_some_and(|n| n == CHUNKS) {
            (dir.with_file_name(DATABASE), dir.to_owned())
        } else if dir.extension().is_some_and(|ext| ext == CHUNKS) {
            (dir.with_extension(""), dir.to_owned())
        } else {
            // Standalone runs share a store without a session header.
            (dir.join(DATABASE), dir.join("packs"))
        };
        if dir.join("format").try_exists()? || dir.join("index").try_exists()? {
            bail!("unsupported legacy store in {}", dir.display());
        }
        Ok(Self {
            dir: dir.to_owned(),
            db,
            packs,
        })
    }

    pub(crate) fn lock(&self) -> Result<LockFile> {
        Ok(File::open(&self.packs)?.into())
    }

    pub(crate) fn pack(&self, id: u32) -> PathBuf {
        self.packs.join(format!("{id:08}.pack"))
    }

    pub(crate) fn pack_ids(&self) -> Result<Vec<u32>> {
        let mut ids = Vec::new();
        for entry in fs::read_dir(&self.packs)? {
            let path = entry?.path();
            if path.extension().is_some_and(|ext| ext == "pack") {
                let id = path
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .and_then(|s| s.parse::<u32>().ok())
                    .with_context(|| format!("invalid pack path {}", path.display()))?;
                if self.pack(id) != path {
                    bail!("noncanonical pack name {}", path.display());
                }
                ids.push(id);
            }
        }
        ids.sort_unstable();
        Ok(ids)
    }
}

struct Pack {
    id: u32,
    size: u64,
    file: BufWriter<File>,
}

pub(crate) struct PackWriter<'a> {
    layout: &'a Layout,
    conn: &'a mut SqliteConnection,
    next: u32,
    open: Option<Pack>,
    entries: Vec<(Hash, Location)>,
    created: bool,
}

impl<'a> PackWriter<'a> {
    pub(crate) fn new(layout: &'a Layout, conn: &'a mut SqliteConnection, next: u32) -> Self {
        Self {
            layout,
            conn,
            next,
            open: None,
            entries: Vec::new(),
            created: false,
        }
    }

    pub(crate) fn resume(layout: &'a Layout, conn: &'a mut SqliteConnection) -> Result<Self> {
        let mut writer = Self::new(layout, conn, 0);
        if let Some((id, size, sealed)) = catalog::last_pack(writer.conn)? {
            writer.next = id.checked_add(1).context("pack number overflow")?;
            if !sealed {
                let file = OpenOptions::new().append(true).open(layout.pack(id))?;
                let actual = file.metadata()?.len();
                if actual < size {
                    bail!("truncated pack {id}");
                }
                // A failed or interrupted append never changed committed_size.
                if actual > size {
                    file.set_len(size)?;
                }
                writer.open = Some(Pack {
                    id,
                    size,
                    file: BufWriter::with_capacity(256 * 1024, file),
                });
            }
        }
        Ok(writer)
    }

    fn close(&mut self, sealed: bool) -> Result<()> {
        if let Some(mut pack) = self.open.take() {
            pack.file.flush()?;
            if durable() {
                pack.file.get_ref().sync_all()?;
            }
            catalog::record_pack(self.conn, pack.id, pack.size, sealed)?;
        }
        Ok(())
    }

    pub(crate) fn append(&mut self, hash: Hash, bytes: &[u8], raw: usize) -> Result<()> {
        if self
            .open
            .as_ref()
            .is_some_and(|pack| pack.size + bytes.len() as u64 > PACK_MAX)
        {
            self.close(true)?;
        }
        while self.open.is_none() {
            let id = self.next;
            self.next = id.checked_add(1).context("pack number overflow")?;
            match OpenOptions::new()
                .create_new(true)
                .write(true)
                .open(self.layout.pack(id))
            {
                Ok(file) => {
                    self.created = true;
                    self.open = Some(Pack {
                        id,
                        size: 0,
                        file: BufWriter::with_capacity(256 * 1024, file),
                    });
                }
                // A crash before the first commit left an unindexed file.
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e.into()),
            }
        }
        let pack = self.open.as_mut().expect("opened above");
        let loc = Location {
            pack: pack.id,
            offset: pack.size,
            len: bytes.len().try_into()?,
            raw,
        };
        #[cfg(test)]
        tests::cut_short(&mut pack.file, bytes)?;
        pack.file.write_all(bytes)?;
        pack.size += bytes.len() as u64;
        self.entries.push((hash, loc));
        Ok(())
    }

    pub(crate) fn finish(mut self) -> Result<Vec<(Hash, Location)>> {
        if !self.entries.is_empty() {
            self.close(self.open.as_ref().is_some_and(|p| p.size >= PACK_MAX))?;
            if self.created && durable() {
                File::open(&self.layout.packs)?.sync_all()?;
            }
            catalog::record_chunks(self.conn, &self.entries)?;
        }
        Ok(self.entries)
    }
}
