//! Read the newest matching row. A directory lookup fetches one name, and
//! a file request fetches only intersecting extent pages.
use super::*;
use rusqlite::{OptionalExtension, params};

impl Inode {
    pub(super) fn row(row: &rusqlite::Row<'_>) -> rusqlite::Result<Self> {
        let mode: u32 = row.get("mode")?;
        let origin = if let Some(input) = row.get("origin")? {
            Some(Origin {
                input,
                relative: row.get("relative")?,
                captured: row.get("captured")?,
            })
        } else {
            None
        };
        let id = row.get("inode")?;
        let data = match mode & 0o170000 {
            REG => Data::File(FileData {
                id,
                len: row.get("size")?,
                base: row.get("base")?,
                observed: row.get("observed")?,
                ..Default::default()
            }),
            DIR => Data::Directory(Directory {
                id,
                listing: Listing {
                    id,
                    count: row.get("listed")?,
                    last: row.get("last_name")?,
                    eof: row.get("eof")?,
                    ..Default::default()
                },
                ..Default::default()
            }),
            LINK => Data::Link(row.get("target")?),
            _ => return Err(rusqlite::Error::InvalidQuery),
        };
        Ok(Self {
            origin,
            mount: row.get("mount")?,
            read_only: row.get("read_only")?,
            mode,
            uid: row.get("uid")?,
            gid: row.get("gid")?,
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
        let mut last = "";
        let mut eof = false;
        match &self.data {
            Data::Directory(dir) => {
                listed = dir.listing.count;
                last = &dir.listing.last;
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
                    sql.prepare_cached("INSERT INTO source_listing VALUES(1,?,?,?,?)")?
                        .execute(params![id, cookie, name, kind])?;
                }
            }
            Data::File(f) => {
                size = f.len;
                base = f.base;
                observed = f.observed;
                if let Some(stop) = f.cut {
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
                    .execute(params![id, at, e.hash, e.size, e.skip, e.len])?;
                }
                if f.cut.is_some() {
                    // A truncate can discard entire pages outside the loaded
                    // window. Let SQLite reclaim their private payloads.
                    sql.prepare_cached("DELETE FROM source_objects WHERE NOT EXISTS(SELECT 1 FROM source_extents WHERE hash=source_objects.hash)")?.execute([])?;
                }
                for (&at, old) in &f.local {
                    if f.extents.get(&at).is_none_or(|e| e.hash != old.hash) {
                        sql.prepare_cached("DELETE FROM source_objects WHERE hash=?1 AND NOT EXISTS(SELECT 1 FROM source_extents WHERE hash=?1)")?.execute([old.hash])?;
                    }
                }
            }
            Data::Link(bytes) => target = Some(bytes),
        }
        sql.prepare_cached(
            "INSERT OR REPLACE INTO source_inodes VALUES(1,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        )?
        .execute(params![
            id,
            self.mount,
            self.read_only,
            self.mode,
            self.uid,
            self.gid,
            origin.map(|o| o.input),
            origin.map(|o| &o.relative),
            origin.and_then(|o| o.captured),
            size,
            base,
            observed,
            target,
            listed,
            last,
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
    pub(super) fn kind(&self, db: &Layer, name: &str) -> Result<Option<u32>> {
        for schema in &db.schemas {
            if let Some(kind) = db.sql.prepare_cached(&format!("SELECT kind FROM {schema}.source_listing WHERE branch_id=1 AND parent=? AND name=?"))?.query_row(params![self.id, name], |r| r.get(0)).optional()? {
                return Ok(Some(kind));
            }
        }
        Ok(None)
    }
    pub(super) fn entry(&self, db: &Layer, cookie: usize) -> Result<(String, u32)> {
        for schema in &db.schemas {
            if let Some(row) = db.sql.prepare_cached(&format!("SELECT name,kind FROM {schema}.source_listing WHERE branch_id=1 AND parent=? AND cookie=?"))?.query_row(params![self.id, cookie], |r| Ok((r.get(0)?, r.get(1)?))).optional()? {
                return Ok(row);
            }
        }
        anyhow::bail!("missing source listing")
    }
    pub(super) fn matches(&self, db: &Layer, path: &Path) -> Result<bool> {
        let mut after = String::new();
        for offset in (0..self.count).step_by(256) {
            let n = 256.min(self.count - offset);
            let expected = (1..=n)
                .map(|i| self.entry(db, offset + i))
                .collect::<Result<Names>>()?;
            if host_page(path, &after, n, |_| Ok(false))? != expected {
                return Ok(false);
            }
            after = expected
                .last_key_value()
                .context("missing directory page")?
                .0
                .clone();
        }
        Ok(!self.eof || host_page(path, &after, 1, |_| Ok(false))?.is_empty())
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
                let mut stmt = db.sql.prepare_cached(&format!("SELECT offset,hash,blob_size,blob_offset,length FROM {schema}.source_extents WHERE branch_id=1 AND inode=? AND offset BETWEEN ? AND ? AND offset+length>? ORDER BY offset"))?;
                let mut rows = stmt.query(params![
                    self.id,
                    first,
                    last,
                    if partial { start } else { lo }
                ])?;
                let mut found = false;
                while let Some(row) = rows.next()? {
                    found = true;
                    let at = row.get(0)?;
                    let extent = Extent {
                        hash: row.get(1)?,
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
                "SELECT * FROM {schema}.source_inodes WHERE branch_id=1 AND inode=?"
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
    let tx = db.sql.savepoint()?;
    for (hash, data) in batch {
        tx.prepare_cached("INSERT OR IGNORE INTO source_objects VALUES(?,?)")?
            .execute(params![hash, data])?;
    }
    for (id, node) in changes {
        node.save(&tx, id)?;
    }
    if db.state.next != next {
        tx.prepare_cached("UPDATE source_branches SET next_inode=? WHERE branch_id=1")?
            .execute([next])?;
    }
    tx.commit()?;
    db.state.next = next;
    db.key = key;
    Ok(key)
}
