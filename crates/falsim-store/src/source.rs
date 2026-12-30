//! A private SQLite writer per node and fork. Sealing publishes the database
//! under its root. Readers attach these files read-only, newest first.
//! The entry catalog owns local bindings and the coordinator's input heads.
use crate::Hash;
use anyhow::{Context, Result, ensure};
use rusqlite::{Connection, OpenFlags, OptionalExtension, params, types::ValueRef};
use std::{
    fs,
    path::{Path, PathBuf},
    time::Duration,
};

const SCHEMA: &str = include_str!("../../falsim-core/migrations/0005_source_objects/up.sql");
const TABLES: &[(&str, &str)] = &[
    ("inodes", "inode"),
    ("dirents", "parent,name"),
    ("listing", "parent,cookie"),
    ("extents", "inode,offset"),
    ("cuts", "inode"),
];

thread_local! {
    static OPENS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

fn connect(path: &Path, write: bool) -> Result<Connection> {
    OPENS.set(OPENS.get() + 1);
    let flags = if write {
        OpenFlags::SQLITE_OPEN_READ_WRITE
    } else {
        OpenFlags::SQLITE_OPEN_READ_ONLY
    };
    let conn = Connection::open_with_flags(
        path,
        flags | OpenFlags::SQLITE_OPEN_URI | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .with_context(|| format!("opening VirtioFS database {}", path.display()))?;
    conn.busy_timeout(Duration::from_secs(30))?;
    conn.set_prepared_statement_cache_capacity(128);
    conn.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA foreign_keys=ON")?;
    Ok(conn)
}

fn directory(db: &Path) -> PathBuf {
    db.with_extension("sqlite.sources")
}
pub fn layer_path(db: &Path, root: &Hash) -> PathBuf {
    directory(db).join(format!("{}.sqlite", crate::hex(root)))
}
fn working(db: &Path, id: i64, epoch: i64) -> PathBuf {
    directory(db).join(format!("input-{id}-{epoch}"))
}

#[derive(Debug)]
pub struct Objects {
    db: PathBuf,
    conn: Connection,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Head {
    pub root: Hash,
    pub epoch: i64,
}

impl Objects {
    pub fn connection_count() -> usize {
        OPENS.get()
    }
    pub fn open(db: &Path, writable: bool) -> Result<Self> {
        Ok(Self {
            db: db.into(),
            conn: connect(db, writable)?,
        })
    }

    pub fn register(&mut self, root: &Hash, inputs: &[(u64, Vec<u8>)]) -> Result<()> {
        let tx = self.conn.transaction()?;
        for (inode, path) in inputs {
            tx.execute(
                "INSERT OR IGNORE INTO source_paths VALUES(?,?,?)",
                params![root, inode, path],
            )?;
        }
        tx.commit()?;
        Ok(())
    }
    pub fn path(&self, root: &Hash, inode: u64) -> Result<Option<Vec<u8>>> {
        Ok(self
            .conn
            .prepare_cached("SELECT path FROM source_paths WHERE root=? AND inode=?")?
            .query_row(params![root, inode], |r| r.get(0))
            .optional()?)
    }
    pub fn branch(&self, root: &Hash) -> Result<i64> {
        ensure!(
            layer_path(&self.db, root).is_file(),
            "missing VirtioFS input layer"
        );
        Ok(self.conn.query_row(
            "INSERT INTO source_heads(root) VALUES(?) RETURNING id",
            [root],
            |r| r.get(0),
        )?)
    }
    pub fn cursor(&self, id: i64) -> Result<Head> {
        Ok(self
            .conn
            .prepare_cached("SELECT root,epoch FROM source_heads WHERE id=?")?
            .query_row([id], |r| {
                Ok(Head {
                    root: r.get(0)?,
                    epoch: r.get(1)?,
                })
            })?)
    }
    pub fn release(&self, id: i64) -> Result<()> {
        let head = self.cursor(id)?;
        self.conn
            .execute("DELETE FROM source_heads WHERE id=?", [id])?;
        let _ = fs::remove_file(working(&self.db, id, head.epoch));
        Ok(())
    }

    // Workers are quiescent while the coordinator reads or changes a head.
    // Advance the generation before resuming so an open worker can never
    // write into an already published file, even after a rewind.
    pub fn head(&self, id: i64) -> Result<Hash> {
        let head = self.cursor(id)?;
        let path = working(&self.db, id, head.epoch);
        if !path.try_exists()? {
            return Ok(head.root);
        }
        let layer = Layer::inputs(&self.db, id, head)?;
        if !layer
            .sql
            .query_row("SELECT EXISTS(SELECT 1 FROM source_inodes)", [], |r| {
                r.get::<_, bool>(0)
            })?
        {
            return Ok(head.root);
        }
        ensure!(
            layer.state.parent == Some(head.root),
            "stale VirtioFS input layer"
        );
        let key = digest(&layer.sql, "main", layer.state, None)?;
        // Do the potentially expensive work without a catalog writer.
        let target = layer_path(&self.db, &key);
        let compact = layer.schemas.len() > MAX_PARENTS;
        if compact {
            layer.flatten()?.seal(Some(key))?;
        } else {
            seal(&layer.sql, layer.state, key)?;
        }
        let tx = self.conn.unchecked_transaction()?;
        ensure!(
            tx.execute(
                "UPDATE source_heads SET root=?,epoch=epoch+1 WHERE id=? AND epoch=?",
                params![key, id, head.epoch]
            )? == 1,
            "VirtioFS head changed"
        );
        if !compact {
            publish(&path, &target)?;
        }
        if let Err(e) = tx.commit() {
            if !compact && same_file(&path, &target)? {
                fs::remove_file(target)?;
            }
            return Err(e.into());
        }
        let _ = fs::remove_file(path);
        Ok(key)
    }

    pub fn restore_heads<T>(
        db: &Path,
        updates: &[(i64, Hash)],
        restore: impl FnOnce() -> Result<T>,
    ) -> Result<T> {
        if updates.is_empty() {
            return restore();
        }
        let store = Self::open(db, true)?;
        let mut previous = Vec::new();
        for (id, key) in updates {
            ensure!(
                layer_path(db, key).is_file(),
                "missing VirtioFS restore layer"
            );
            previous.push((*id, store.head(*id)?));
        }
        let replace = |entries: &[(i64, Hash)]| -> Result<()> {
            let tx = store.conn.unchecked_transaction()?;
            for (id, key) in entries {
                ensure!(
                    tx.execute(
                        "UPDATE source_heads SET root=?, epoch=epoch+1 WHERE id=?",
                        params![key, id]
                    )? == 1,
                    "missing VirtioFS branch"
                );
            }
            tx.commit()?;
            Ok(())
        };
        replace(updates)?;
        match restore() {
            Ok(v) => Ok(v),
            Err(e) => {
                replace(&previous)?;
                Err(e)
            }
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Info {
    pub parent: Option<Hash>,
    pub bindings: Hash,
    pub next: u64,
}

fn info(conn: &Connection, schema: &str) -> Result<Option<Info>> {
    Ok(conn
        .prepare_cached(&format!(
            "SELECT parent,bindings,next_inode FROM {schema}.source_branches WHERE branch_id=1"
        ))?
        .query_row([], |r| {
            Ok(Info {
                parent: r.get(0)?,
                bindings: r.get(1)?,
                next: r.get(2)?,
            })
        })
        .optional()?)
}

fn publish(from: &Path, to: &Path) -> Result<()> {
    match fs::hard_link(from, to) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists && to.is_file() => Ok(()),
        Err(e) => Err(e.into()),
    }
}

fn same_file(a: &Path, b: &Path) -> Result<bool> {
    use std::os::unix::fs::MetadataExt;
    Ok(fs::metadata(a)?.ino() == fs::metadata(b)?.ino())
}

fn digest(conn: &Connection, schema: &str, info: Info, key: Option<Hash>) -> Result<Hash> {
    let mut h = blake3::Hasher::new_derive_key("falsim relational filesystem v1");
    h.update(&key.unwrap_or_default())
        .update(&info.bindings)
        .update(&info.next.to_le_bytes())
        .update(&info.parent.unwrap_or_default());
    for (table, order) in TABLES {
        h.update(table.as_bytes());
        let mut stmt = conn.prepare_cached(&format!(
            "SELECT * FROM {schema}.source_{table} WHERE branch_id=1 ORDER BY {order}"
        ))?;
        let mut rows = stmt.query([])?;
        while let Some(row) = rows.next()? {
            for i in 1..row.as_ref().column_count() {
                match row.get_ref(i)? {
                    ValueRef::Null => {
                        h.update(&[0]);
                    }
                    ValueRef::Integer(v) => {
                        h.update(&[1]).update(&v.to_le_bytes());
                    }
                    ValueRef::Text(v) | ValueRef::Blob(v) => {
                        h.update(&[2])
                            .update(&(v.len() as u64).to_le_bytes())
                            .update(v);
                    }
                    _ => anyhow::bail!("invalid filesystem metadata"),
                }
            }
        }
    }
    Ok(*h.finalize().as_bytes())
}

fn seal(conn: &Connection, info: Info, key: Hash) -> Result<()> {
    let checksum = digest(conn, "main", info, Some(key))?;
    conn.execute(
        "UPDATE source_branches SET root=?,checksum=? WHERE branch_id=1",
        params![key, checksum],
    )?;
    Ok(())
}

// Keep two attachment slots free. At the limit roll the layers
// together in a new private file. The original snapshots remain unchanged.
const MAX_PARENTS: usize = 8;

#[derive(Debug)]
pub struct Layer {
    pub sql: Connection,
    file: Option<tempfile::NamedTempFile>,
    db: PathBuf,
    pub state: Info,
    pub key: Hash,
    pub schemas: Vec<String>,
}

impl Layer {
    fn empty(db: &Path, replay: bool) -> Result<Self> {
        let file = if replay {
            tempfile::NamedTempFile::new()?
        } else {
            fs::create_dir_all(directory(db))?;
            tempfile::Builder::new()
                .prefix("delta-")
                .tempfile_in(directory(db))?
        };
        let sql = connect(file.path(), true)?;
        sql.execute_batch(
            "PRAGMA journal_mode=MEMORY; PRAGMA synchronous=OFF; PRAGMA cache_size=-4096",
        )?;
        sql.execute_batch(SCHEMA)?;
        Ok(Self {
            sql,
            file: Some(file),
            db: db.into(),
            state: Info {
                parent: None,
                bindings: [0; 32],
                next: 4,
            },
            key: [0; 32],
            schemas: vec!["main".into()],
        })
    }

    pub fn boot(db: &Path, bindings: Hash, next: u64) -> Result<Self> {
        let mut layer = Self::empty(db, false)?;
        layer.state = Info {
            parent: None,
            bindings,
            next,
        };
        layer.init()?;
        Ok(layer)
    }

    fn init(&self) -> Result<()> {
        self.sql.execute(
            "INSERT INTO source_branches(branch_id,parent,bindings,next_inode) VALUES(1,?,?,?)",
            params![self.state.parent, self.state.bindings, self.state.next],
        )?;
        Ok(())
    }

    pub fn child(db: &Path, key: Hash, replay: bool) -> Result<Self> {
        let mut layer = Self::empty(db, replay)?;
        layer.attach(key)?;
        layer.init()?;
        Ok(layer)
    }

    pub fn inputs(db: &Path, id: i64, head: Head) -> Result<Self> {
        let path = working(db, id, head.epoch);
        if !path.try_exists()? {
            let mut layer = Self::child(db, head.root, false)?;
            fs::hard_link(
                layer.file.take().context("missing input delta")?.path(),
                path,
            )?;
            return Ok(layer);
        }
        let sql = connect(&path, true)?;
        sql.execute_batch("PRAGMA journal_mode=MEMORY; PRAGMA synchronous=OFF")?;
        let state = info(&sql, "main")?.context("missing VirtioFS input state")?;
        let mut layer = Self {
            sql,
            db: db.into(),
            state,
            file: None,
            key: head.root,
            schemas: vec!["main".into()],
        };
        layer.attach(head.root)?;
        layer.state = state;
        Ok(layer)
    }

    fn attach(&mut self, key: Hash) -> Result<()> {
        self.key = key;
        let mut parent = Some(key);
        while let Some(hash) = parent {
            ensure!(
                self.schemas.len() <= MAX_PARENTS,
                "invalid VirtioFS ancestry"
            );
            let schema = format!("p{}", self.schemas.len());
            let uri = crate::catalog::sqlite_uri(&layer_path(&self.db, &hash), "ro&immutable=1")?;
            self.sql
                .execute(&format!("ATTACH DATABASE ? AS {schema}"), [uri])?;
            let state = info(&self.sql, &schema)?.context("missing VirtioFS parent")?;
            let root: Hash = self.sql.query_row(
                &format!("SELECT root FROM {schema}.source_branches WHERE branch_id=1"),
                [],
                |r| r.get(0),
            )?;
            ensure!(root == hash, "incorrect VirtioFS parent");
            if self.schemas.len() == 1 {
                self.state = Info {
                    parent: Some(key),
                    ..state
                };
            }
            self.schemas.push(schema);
            parent = state.parent;
        }
        Ok(())
    }

    pub fn get(&self, key: &Hash) -> Result<Option<Vec<u8>>> {
        self.get_in(key, &self.schemas)
    }

    fn get_in(&self, key: &Hash, schemas: &[String]) -> Result<Option<Vec<u8>>> {
        for schema in schemas {
            let data: Option<Vec<u8>> = self
                .sql
                .prepare_cached(&format!(
                    "SELECT data FROM {schema}.source_objects WHERE hash=?"
                ))?
                .query_row([key], |r| r.get(0))
                .optional()?;
            if let Some(bytes) = data {
                ensure!(
                    blake3::hash(&bytes).as_bytes() == key,
                    "corrupt VirtioFS block"
                );
                return Ok(Some(bytes));
            }
        }
        Ok(None)
    }

    pub fn seal(&self, key: Option<Hash>) -> Result<Hash> {
        let key = match key {
            Some(k) => k,
            None => digest(&self.sql, "main", self.state, None)?,
        };
        if self.schemas.len() > MAX_PARENTS {
            let out = self.flatten()?;
            return out.seal(Some(key));
        }
        seal(&self.sql, self.state, key)?;
        self.publish(key)?;
        Ok(key)
    }

    fn publish(&self, key: Hash) -> Result<()> {
        let path = self
            .file
            .as_ref()
            .context("missing VirtioFS private database")?
            .path();
        publish(path, &layer_path(&self.db, &key))
    }
}

impl Layer {
    // Keep the boot layer and the first populated snapshot shared. Only
    // combine the later edits. Apply layers in order, masking inherited
    // pages after truncation even if the file subsequently grew again.
    fn flatten(&self) -> Result<Self> {
        let (edits, base) = self.schemas.split_at(self.schemas.len() - 2);
        let sql = format!(
            "SELECT root FROM {}.source_branches WHERE branch_id=1",
            base[0]
        );
        let parent: Hash = self.sql.query_row(&sql, [], |r| r.get(0))?;
        let mut out = Self::empty(&self.db, false)?;
        out.state = Info {
            parent: Some(parent),
            ..self.state
        };
        out.init()?;
        let tx = out.sql.unchecked_transaction()?;
        for schema in edits.iter().rev() {
            for (table, _) in &TABLES[..3] {
                copy_rows(&self.sql, schema, 1, &tx, 1, table)?;
            }
            let mut cuts = self
                .sql
                .prepare(&format!("SELECT inode,stop FROM {schema}.source_cuts"))?;
            let mut rows = cuts.query([])?;
            while let Some(row) = rows.next()? {
                let inode: u64 = row.get(0)?;
                let stop: u64 = row.get(1)?;
                tx.prepare_cached(
                    "DELETE FROM source_extents WHERE branch_id=1 AND inode=? AND offset>=?",
                )?
                .execute(params![inode, stop])?;
                tx.prepare_cached("INSERT INTO source_cuts VALUES(1,?,?) ON CONFLICT DO UPDATE SET stop=min(stop,excluded.stop)")?
                    .execute(params![inode,stop])?;
            }
            let mut pages = self.sql.prepare(&format!(
                "SELECT DISTINCT inode,offset/? FROM {schema}.source_extents"
            ))?;
            let mut rows = pages.query([EXTENT_PAGE])?;
            while let Some(row) = rows.next()? {
                let start = row.get::<_, usize>(1)? * EXTENT_PAGE;
                tx.prepare_cached("DELETE FROM source_extents WHERE branch_id=1 AND inode=? AND offset BETWEEN ? AND ?")?.execute(params![row.get::<_, u64>(0)?, start, start + EXTENT_PAGE - 1])?;
            }
            copy_rows(&self.sql, schema, 1, &tx, 1, "extents")?;
        }
        {
            let mut blocks = tx.prepare("SELECT DISTINCT hash FROM source_extents")?;
            let mut rows = blocks.query([])?;
            while let Some(row) = rows.next()? {
                let hash: Hash = row.get(0)?;
                let Some(data) = self.get_in(&hash, edits)? else {
                    self.get_in(&hash, base)?
                        .context("missing inherited VirtioFS extent")?;
                    continue;
                };
                tx.prepare_cached("INSERT INTO source_objects VALUES(?,?)")?
                    .execute(params![hash, data])?;
            }
        }
        tx.commit()?;
        Ok(out)
    }

    pub fn verify(&self) -> Result<()> {
        for schema in &self.schemas[1..] {
            let state = info(&self.sql, schema)?.context("missing source layer")?;
            let (key, checksum): (Hash, Hash) = self.sql.query_row(
                &format!("SELECT root,checksum FROM {schema}.source_branches WHERE branch_id=1"),
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?;
            ensure!(
                digest(&self.sql, schema, state, Some(key))? == checksum,
                "corrupt VirtioFS metadata"
            );
            let mut query = self.sql.prepare(&format!(
                "SELECT hash,blob_size FROM {schema}.source_extents"
            ))?;
            let mut rows = query.query([])?;
            while let Some(row) = rows.next()? {
                let data = self.get(&row.get(0)?)?.context("missing VirtioFS data")?;
                ensure!(
                    data.len() == row.get::<_, usize>(1)?,
                    "invalid VirtioFS extent payload"
                );
            }
        }
        Ok(())
    }
}

pub const EXTENT_PAGE: usize = 64 * 1024;

fn copy_rows(
    src: &Connection,
    schema: &str,
    from: i64,
    dest: &Connection,
    to: i64,
    table: &str,
) -> Result<()> {
    let mut query = src.prepare(&format!(
        "SELECT * FROM {schema}.source_{table} WHERE branch_id=?"
    ))?;
    let count = query.column_count();
    let placeholders = vec!["?"; count].join(",");
    let mut insert = dest.prepare(&format!(
        "INSERT OR REPLACE INTO source_{table} VALUES ({placeholders})"
    ))?;
    let mut rows = query.query([from])?;
    while let Some(row) = rows.next()? {
        let mut values = vec![rusqlite::types::Value::Integer(to)];
        for i in 1..count {
            values.push(row.get(i)?);
        }
        insert.execute(rusqlite::params_from_iter(values))?;
    }
    Ok(())
}

// Portable snapshots hold just the selected layers in their own SQLite
// database. Copy typed rows, never paths, mutable heads or raw database pages.
impl Objects {
    pub fn portable(&self) -> Result<bool> {
        Ok(self
            .conn
            .query_row("SELECT EXISTS(SELECT 1 FROM source_branches)", [], |r| {
                r.get(0)
            })?)
    }

    pub fn pack(&self, layer: &Layer) -> Result<()> {
        let tx = self.conn.unchecked_transaction()?;
        for schema in &layer.schemas[1..] {
            let (key, checksum): (Hash, Hash) = layer.sql.query_row(
                &format!("SELECT root,checksum FROM {schema}.source_branches WHERE branch_id=1"),
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?;
            let state = info(&layer.sql, schema)?.context("missing layer")?;
            let Some(id) = tx
                .query_row("INSERT OR IGNORE INTO source_branches(root,parent,bindings,next_inode,checksum) VALUES(?,?,?,?,?) RETURNING branch_id", params![key, state.parent, state.bindings, state.next, checksum], |r| r.get(0))
                .optional()?
            else {
                continue;
            };
            for (table, _) in TABLES {
                copy_rows(&layer.sql, schema, 1, &tx, id, table)?;
            }
            let mut blocks = layer.sql.prepare(&format!(
                "SELECT DISTINCT hash FROM {schema}.source_extents"
            ))?;
            let mut rows = blocks.query([])?;
            while let Some(row) = rows.next()? {
                let hash: Hash = row.get(0)?;
                let data = layer.get(&hash)?.context("missing source extent")?;
                tx.prepare_cached("INSERT OR IGNORE INTO source_objects VALUES(?,?)")?
                    .execute(params![hash, data])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    pub fn unpack(&self, db: &Path, root: Hash) -> Result<()> {
        let mut current = Some(root);
        for _ in 0..MAX_PARENTS {
            let Some(key) = current else { return Ok(()) };
            if layer_path(db, &key).is_file() {
                return Ok(());
            }
            let (id, state, checksum): (i64, Info, Hash) = self.conn.query_row("SELECT branch_id,parent,bindings,next_inode,checksum FROM source_branches WHERE root=?", [key], |r| Ok((r.get(0)?, Info { parent: r.get(1)?, bindings: r.get(2)?, next: r.get(3)? }, r.get(4)?)))?;
            let mut out = Layer::empty(db, false)?;
            out.state = state;
            out.init()?;
            let tx = out.sql.unchecked_transaction()?;
            for (table, _) in TABLES {
                copy_rows(&self.conn, "main", id, &tx, 1, table)?;
            }
            let mut blocks = self
                .conn
                .prepare("SELECT DISTINCT hash FROM source_extents WHERE branch_id=?")?;
            let mut rows = blocks.query([id])?;
            while let Some(row) = rows.next()? {
                let hash: Hash = row.get(0)?;
                let data: Vec<u8> = self
                    .conn
                    .prepare_cached(
                        "SELECT data FROM source_objects WHERE hash=? AND length(data)<=65536",
                    )?
                    .query_row([hash], |r| r.get(0))?;
                ensure!(
                    blake3::hash(&data).as_bytes() == &hash,
                    "corrupt source extent"
                );
                tx.prepare_cached("INSERT INTO source_objects VALUES(?,?)")?
                    .execute(params![hash, data])?;
            }
            tx.commit()?;
            ensure!(
                digest(&out.sql, "main", state, Some(key))? == checksum,
                "corrupt source metadata"
            );
            out.seal(Some(key))?;
            current = state.parent;
        }
        ensure!(current.is_none(), "invalid VirtioFS ancestry");
        Ok(())
    }

    pub fn sweep(db: &Path, live: &crate::PageSet) -> Result<()> {
        let dir = directory(db);
        if !dir.try_exists()? {
            return Ok(());
        }
        let mut store = Self::open(db, true)?;
        let tx = store
            .conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        if tx.query_row("SELECT EXISTS(SELECT 1 FROM source_heads)", [], |r| {
            r.get::<_, bool>(0)
        })? {
            return Ok(());
        }
        for item in fs::read_dir(dir)? {
            let item = item?;
            let path = item.path();
            if !item.file_type()?.is_file() {
                continue;
            }
            if item
                .file_name()
                .to_str()
                .is_some_and(|name| name.starts_with("input-"))
            {
                // A rewind can leave an empty working file in an old epoch.
                fs::remove_file(path)?;
                continue;
            }
            if path.extension().is_some_and(|v| v == "sqlite")
                && let Some(key) = path
                    .file_stem()
                    .and_then(|v| v.to_str())
                    .and_then(|v| blake3::Hash::from_hex(v).ok())
                && !live.contains(key.as_bytes())
            {
                tx.execute("DELETE FROM source_paths WHERE root=?", [key.as_bytes()])?;
                fs::remove_file(path)?;
            }
        }
        tx.commit()?;
        Ok(())
    }
}

impl Objects {
    pub fn temporary() -> Result<tempfile::TempDir> {
        Ok(tempfile::tempdir()?)
    }

    pub fn install(&self, layer: &Layer) -> Result<()> {
        fs::create_dir_all(directory(&self.db))?;
        for schema in layer.schemas[1..].iter().rev() {
            let root: Hash = layer.sql.query_row(
                &format!("SELECT root FROM {schema}.source_branches WHERE branch_id=1"),
                [],
                |r| r.get(0),
            )?;
            let path = layer_path(&self.db, &root);
            if !path.try_exists()? {
                let temp = tempfile::NamedTempFile::new_in(directory(&self.db))?;
                fs::copy(layer_path(&layer.db, &root), temp.path())?;
                publish(temp.path(), &path)?;
            }
        }
        Ok(())
    }
}
