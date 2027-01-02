//! Read the newest matching row. A directory lookup fetches one name, and
//! a file request fetches only intersecting extent pages.
use super::*;
use rusqlite::{OptionalExtension, params};

// Keep the projection explicit so the request path can skip per-column
// name searches, independent of the SQLite table's physical column order.
const INODE_FIELDS: &str = "inode,mount,read_only,mode,uid,gid,atime,atime_ns,mtime,mtime_ns,ctime,ctime_ns,origin,relative,captured,size,base,observed,target,listed,eof";

impl Inode {
    pub(super) fn row(row: &rusqlite::Row<'_>) -> rusqlite::Result<Self> {
        let mode: u32 = row.get(3)?;
        let external_target = if (mode & 0o170000) == LINK {
            None
        } else {
            row.get(18)?
        };
        let origin = if let Some(input) = row.get(12)? {
            Some(Origin {
                input,
                relative: row.get(13)?,
                captured: row.get(14)?,
                external_target,
            })
        } else {
            None
        };
        let id = row.get(0)?;
        let data = match mode & 0o170000 {
            REG => Data::File(FileData {
                id,
                len: row.get(15)?,
                base: row.get(16)?,
                observed: row.get(17)?,
                ..Default::default()
            }),
            DIR => Data::Directory(Directory {
                id,
                listing: Listing {
                    id,
                    count: row.get(19)?,
                    eof: row.get(20)?,
                    ..Default::default()
                },
                ..Default::default()
            }),
            LINK => Data::Link(row.get(18)?),
            _ => return Err(rusqlite::Error::InvalidQuery),
        };
        Ok(Self {
            times: Times {
                access: Timestamp {
                    seconds: row.get(6)?,
                    nanos: row.get(7)?,
                },
                modified: Timestamp {
                    seconds: row.get(8)?,
                    nanos: row.get(9)?,
                },
                changed: Timestamp {
                    seconds: row.get(10)?,
                    nanos: row.get(11)?,
                },
            },
            origin,
            mount: row.get(1)?,
            read_only: row.get(2)?,
            mode,
            uid: row.get(4)?,
            gid: row.get(5)?,
            data,
        })
    }

    pub(super) fn save(&self, sql: &rusqlite::Connection, id: u64) -> Result<()> {
        let origin = self.origin.as_ref();
        let mut size = 0;
        let mut base = 0;
        let mut observed = false;
        let mut target = None;
        let mut listed = 0;
        let mut eof = false;
        match &self.data {
            Data::Directory(dir) => {
                listed = dir.listing.count;
                eof = dir.listing.eof;
                let mut insert =
                    sql.prepare_cached("INSERT OR REPLACE INTO source_dirents VALUES(1,?,?,?)")?;
                for (name, child) in &dir.entries {
                    insert.execute(params![id, name, child])?;
                }
                for name in &dir.missing {
                    insert.execute(params![id, name, None::<u64>])?;
                }
                for (i, (name, kind)) in dir.listing.added.iter().enumerate() {
                    let cookie = listed - dir.listing.added.len() + i + 1;
                    sql.prepare_cached("INSERT INTO source_listing VALUES(1,?,?,?,?,?)")?
                        .execute(params![id, cookie, name, kind, cookie == listed && !eof])?;
                }
            }
            Data::File(f) => {
                size = f.len;
                base = f.base;
                observed = f.observed;
                if let Some(stop) = f.cut {
                    // Each write belongs to a single extent page, even after
                    // splitting. Whole discarded pages own no surviving bytes.
                    // The partial page is handled by f.local below.
                    let tail = f.len.next_multiple_of(EXTENT_PAGE);
                    if tail <= MAX_FILE {
                        sql.prepare_cached("DELETE FROM source_objects WHERE branch_id=1 AND blob_id IN (SELECT blob_id FROM source_extents WHERE branch_id=1 AND inode=? AND offset>=?)")?.execute(params![id, tail])?;
                    }
                    sql.prepare_cached(
                        "DELETE FROM source_extents WHERE branch_id=1 AND inode=? AND offset>=?",
                    )?
                    .execute(params![id, stop])?;
                    sql.prepare_cached("INSERT INTO source_cuts VALUES(1,?,?) ON CONFLICT DO UPDATE SET stop=min(stop,excluded.stop)")?.execute(params![id, stop])?;
                }
                for &at in f.local.keys() {
                    if !f.extents.contains_key(&at) {
                        sql.prepare_cached(
                            "DELETE FROM source_extents WHERE branch_id=1 AND inode=? AND offset=?",
                        )?
                        .execute(params![id, at])?;
                    }
                }
                for (&at, e) in &f.extents {
                    if f.cut.is_none() && f.local.get(&at) == Some(e) {
                        continue;
                    }
                    sql.prepare_cached(
                        "INSERT OR REPLACE INTO source_extents VALUES(1,?,?,?,?,?,?)",
                    )?
                    .execute(params![id, at, e.blob, e.size, e.skip, e.len])?;
                }
                for (&at, old) in &f.local {
                    if f.extents.get(&at).is_none_or(|e| e.blob != old.blob) {
                        sql.prepare_cached("DELETE FROM source_objects WHERE branch_id=1 AND blob_id=?1 AND NOT EXISTS(SELECT 1 FROM source_extents WHERE branch_id=1 AND blob_id=?1)")?.execute([old.blob])?;
                    }
                }
            }
            Data::Link(bytes) => target = Some(bytes.as_slice()),
        }
        if target.is_none() {
            target = origin.and_then(|o| o.external_target.as_deref());
        }
        sql.prepare_cached(
            "INSERT OR REPLACE INTO source_inodes VALUES(1,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        )?
        .execute(params![
            id,
            self.mount,
            self.read_only,
            self.mode,
            self.uid,
            self.gid,
            self.times.access.seconds,
            self.times.access.nanos,
            self.times.modified.seconds,
            self.times.modified.nanos,
            self.times.changed.seconds,
            self.times.changed.nanos,
            origin.map(|o| o.input),
            origin.map(|o| &o.relative),
            origin.and_then(|o| o.captured),
            size,
            base,
            observed,
            target,
            listed,
            eof
        ])?;
        Ok(())
    }
}

impl Directory {
    pub(super) fn lookup(&mut self, db: &Layer, name: &str) -> Result<()> {
        for schema in &db.schemas {
            let child: Option<Option<u64>> = db.sql.prepare_cached(&format!("SELECT child FROM {schema}.source_dirents WHERE branch_id=1 AND parent=? AND name=?"))?.query_row(params![self.id, name], |r| r.get(0)).optional()?;
            if let Some(value) = child {
                if let Some(id) = value {
                    self.entries.insert(name.to_owned(), id);
                } else {
                    self.missing.insert(name.to_owned());
                }
                break;
            }
        }
        Ok(())
    }

    pub(super) fn next_entry(
        &self,
        db: &Layer,
        after: &str,
    ) -> Result<Option<(String, Option<u64>)>> {
        let mut best: Option<(String, Option<u64>)> = None;
        for schema in &db.schemas {
            let row = db
                .sql
                .prepare_cached(&format!("SELECT name,child FROM {schema}.source_dirents WHERE branch_id=1 AND parent=? AND name>? ORDER BY name LIMIT 1"))?
                .query_row(params![self.id, after], |r| Ok((r.get::<_, String>(0)?, r.get(1)?)))
                .optional()?;
            if let Some(pair) = row
                && best.as_ref().is_none_or(|b| pair.0 < b.0)
            {
                best = Some(pair);
            }
        }
        Ok(best)
    }

    pub(super) fn next_child(&self, db: &Layer, mut after: u64) -> Result<Option<(String, u64)>> {
        loop {
            let mut best: Option<(String, u64)> = None;
            for schema in &db.schemas {
                let row = db
                    .sql
                    .prepare_cached(&format!("SELECT name,child FROM {schema}.source_dirents WHERE branch_id=1 AND parent=? AND child>? ORDER BY child LIMIT 1"))?
                    .query_row(params![self.id, after], |r| Ok((r.get(0)?, r.get(1)?)))
                    .optional()?;
                if let Some(pair) = row
                    && best.as_ref().is_none_or(|b| pair.1 < b.1)
                {
                    best = Some(pair);
                }
            }
            let Some((name, id)) = best else {
                return Ok(None);
            };
            let mut dir = Self {
                id: self.id,
                ..Default::default()
            };
            dir.lookup(db, &name)?;
            if dir.entries.get(&name) == Some(&id) {
                return Ok(Some((name, id)));
            }
            after = id;
        }
    }
}

impl Listing {
    pub(super) fn cookie(&self, db: &Layer, name: &str) -> Result<Option<usize>> {
        for schema in &db.schemas {
            if let Some(cookie) = db.sql.prepare_cached(&format!("SELECT cookie FROM {schema}.source_listing WHERE branch_id=1 AND parent=? AND name=?"))?.query_row(params![self.id, name], |r| r.get(0)).optional()? {
                return Ok(Some(cookie));
            }
        }
        Ok(None)
    }

    pub(super) fn kind(&self, db: &Layer, name: &str) -> Result<Option<u32>> {
        for schema in &db.schemas {
            if let Some(kind) = db.sql.prepare_cached(&format!("SELECT kind FROM {schema}.source_listing WHERE branch_id=1 AND parent=? AND name=?"))?.query_row(params![self.id, name], |r| r.get(0)).optional()? {
                return Ok(Some(kind));
            }
        }
        Ok(None)
    }
    pub(super) fn entry(&self, db: &Layer, cookie: usize) -> Result<(String, u32, bool)> {
        for schema in &db.schemas {
            if let Some(row) = db.sql.prepare_cached(&format!("SELECT name,kind,page_end FROM {schema}.source_listing WHERE branch_id=1 AND parent=? AND cookie=?"))?.query_row(params![self.id, cookie], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).optional()? {
                return Ok(row);
            }
        }
        anyhow::bail!("missing source listing")
    }
    #[allow(
        clippy::too_many_arguments,
        reason = "Listing::matches needs mount context and symlink policy to mirror HostCursor::open"
    )]
    pub(super) fn matches(
        &self,
        db: &Layer,
        path: &Path,
        mount_root: Option<PathBuf>,
        dir_relative: String,
        parent_external: bool,
        follow_external: bool,
        pinned: bool,
    ) -> Result<bool> {
        if self.count == 0 && !self.eof {
            return Ok(true);
        }
        let mut cursor = HostCursor::open(
            self.id,
            open_file(path)?,
            path.to_path_buf(),
            mount_root,
            dir_relative,
            parent_external,
            follow_external,
            pinned,
        )?;
        for cookie in 1..=self.count {
            let (name, kind, _) = self.entry(db, cookie)?;
            if cursor.next_host()? != Some((name, kind)) {
                return Ok(false);
            }
        }
        Ok(!self.eof || cursor.next_host()?.is_none())
    }
}

impl FileData {
    pub(super) fn fetch(&mut self, db: &Layer, start: usize, end: usize) -> Result<()> {
        self.fetch_range(db, start, end, true)
    }

    pub(super) fn fetch_range(
        &mut self,
        db: &Layer,
        start: usize,
        end: usize,
        editing: bool,
    ) -> Result<()> {
        self.extents.clear();
        self.local.clear();
        for page in start / EXTENT_PAGE..end.div_ceil(EXTENT_PAGE) {
            let lo = page * EXTENT_PAGE;
            for schema in &db.schemas {
                // Only the first edit to an inherited page needs to copy
                // its untouched mappings. Already private pages can seek
                // directly to the overlapping rows. Truncate keeps a prefix.
                let partial = (!editing || schema == "main") && start != end;
                let first = if partial {
                    lo.max(start.saturating_sub(BLOCK - 1))
                } else {
                    lo
                };
                let last = if partial {
                    (end - 1).min(lo + EXTENT_PAGE - 1)
                } else {
                    lo + EXTENT_PAGE - 1
                };
                let mut stmt = db.sql.prepare_cached(&format!("SELECT offset,blob_id,blob_size,blob_offset,length FROM {schema}.source_extents WHERE branch_id=1 AND inode=? AND offset BETWEEN ? AND ? AND offset+length>? ORDER BY offset"))?;
                let mut rows =
                    stmt.query(params![self.id, first, last, if partial { start } else { lo }])?;
                let mut found = false;
                while let Some(row) = rows.next()? {
                    found = true;
                    let at = row.get(0)?;
                    let extent = Extent {
                        blob: row.get(1)?,
                        size: row.get(2)?,
                        skip: row.get(3)?,
                        len: row.get(4)?,
                    };
                    ensure!(
                        extent.len <= EXTENT_PAGE - at % EXTENT_PAGE,
                        "invalid VirtioFS extent page"
                    );
                    if editing && schema == "main" {
                        self.local.insert(at, extent.clone());
                    }
                    self.extents.insert(at, extent);
                }
                if found {
                    break;
                }
                let exists = format!(
                    "SELECT EXISTS(SELECT 1 FROM {schema}.source_extents WHERE branch_id=1 AND inode=? AND offset BETWEEN ? AND ?)"
                );
                if partial
                    && db
                        .sql
                        .prepare_cached(&exists)?
                        .query_row(params![self.id, lo, lo + EXTENT_PAGE - 1], |r| {
                            r.get::<_, bool>(0)
                        })?
                {
                    break;
                }
                let cut = format!(
                    "SELECT EXISTS(SELECT 1 FROM {schema}.source_cuts WHERE branch_id=1 AND inode=? AND stop<=?)"
                );
                if db
                    .sql
                    .prepare_cached(&cut)?
                    .query_row(params![self.id, lo], |r| r.get::<_, bool>(0))?
                {
                    break;
                }
            }
        }
        self.validate()
    }
}

pub(super) fn inode(db: &Layer, id: u64) -> Result<Inode> {
    for schema in &db.schemas {
        if let Some(node) = db
            .sql
            .prepare_cached(&format!(
                "SELECT {INODE_FIELDS} FROM {schema}.source_inodes WHERE branch_id=1 AND inode=?"
            ))?
            .query_row([id], Inode::row)
            .optional()?
        {
            return Ok(node);
        }
    }
    anyhow::bail!("missing VirtioFS inode {id}")
}

pub(super) fn save(
    db: &mut Layer,
    next: u64,
    changes: Changes,
    batch: &[(Hash, Vec<u8>)],
) -> Result<Hash> {
    // The machine identity follows logical edits, independent of physical
    // database names, row ids, and when snapshots happened during replay.
    let mut h = blake3::Hasher::new_derive_key("falsim source edits v1");
    h.update(&db.key).update(&next.to_le_bytes());
    bincode::serialize_into(&mut h, &changes)?;
    let key = *h.finalize().as_bytes();
    let invalidates_local = changes.values().any(|node| {
        matches!(
            &node.data,
            Data::File(f) if f.cut.is_some() || !f.local.is_empty()
        )
    });
    let first_blob = db.next_blob;
    let tx = db.sql.savepoint()?;
    for (i, (checksum, data)) in batch.iter().enumerate() {
        tx.prepare_cached("INSERT INTO source_objects VALUES(1,?,?,?)")?
            .execute(params![first_blob + i as u64, checksum, data])?;
    }
    for (id, node) in changes {
        node.save(&tx, id)?;
    }
    if db.state.next != next {
        tx.prepare_cached("UPDATE source_branches SET next_inode=? WHERE branch_id=1")?
            .execute([next])?;
    }
    tx.commit()?;
    if invalidates_local {
        db.clear_local_blocks();
    }
    for (i, (_, data)) in batch.iter().enumerate() {
        db.cache_local_block(first_blob + i as u64, Arc::from(data.as_slice()));
    }
    db.next_blob += batch.len() as u64;
    db.state.next = next;
    db.key = key;
    Ok(key)
}
