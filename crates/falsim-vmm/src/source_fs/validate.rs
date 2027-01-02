use super::*;

impl SourceConfig {
    // Local restart uses sealed layers. Check the chain and mount entries
    // here, and check each payload when the guest actually reads it.
    pub fn check_roots(&self, roots: &BTreeSet<Hash>, read_only: &[bool]) -> Result<()> {
        ensure!(!read_only.is_empty(), "missing source mounts");
        let mut all = roots.clone();
        all.insert(self.root);
        all.insert(self.inputs);
        for key in all {
            let db = Layer::child(&self.database, key, true)?;
            ensure!(
                (4..=LOCAL_COOKIE).contains(&db.state.next),
                "invalid source inode count"
            );
            let root = read_inode(&db, ROOT)?;
            let Data::Directory(mut dir) = root.data else {
                anyhow::bail!("invalid source root")
            };
            ensure!(root.mount == 0 && root.read_only, "invalid source root");
            for (i, &ro) in read_only.iter().enumerate() {
                let name = format!("src{i}");
                dir.lookup(&db, &name)?;
                let id = i as u64 + 3;
                ensure!(
                    id < db.state.next && dir.entries.get(&name) == Some(&id),
                    "invalid source mount"
                );
                let node = read_inode(&db, id)?;
                ensure!(
                    node.mount == id - 2
                        && node.read_only == ro
                        && !matches!(node.data, Data::Link(_)),
                    "invalid source permissions"
                );
            }
        }
        Ok(())
    }

    /// Portable restore, export and collection share the full validation walk.
    pub fn visit(
        &self,
        roots: &BTreeSet<Hash>,
        read_only: &[bool],
        destination: Option<&Objects>,
        mut mark: impl FnMut(Hash),
    ) -> Result<()> {
        ensure!(!read_only.is_empty(), "missing source mounts");
        let catalog = Objects::open(&self.database, false)?;
        let portable = catalog.portable()?;
        let staging = portable.then(Objects::temporary).transpose()?;
        let db = staging
            .as_ref()
            .map(|dir| dir.path().join(falsim_store::DATABASE))
            .unwrap_or_else(|| self.database.clone());
        let mut all = roots.clone();
        all.insert(self.root);
        all.insert(self.inputs);
        for key in all {
            if portable {
                catalog.unpack(&db, key)?;
            }
            let layer = Layer::child(&db, key, true)?;
            layer.verify()?;
            validate(&layer, read_only, key == self.root || key == self.inputs)?;
            for schema in &layer.schemas[1..] {
                mark(layer.sql.query_row(
                    &format!("SELECT root FROM {schema}.source_branches WHERE branch_id=1"),
                    [],
                    |r| r.get(0),
                )?);
            }
            if let Some(dest) = destination {
                if portable {
                    dest.install(&layer)?
                } else {
                    dest.pack(&layer)?
                }
            }
        }
        Ok(())
    }

    /// Verifies each recorded source layer in `keys` and marks the full
    /// ancestor chain for garbage collection.
    pub fn visit_layers(
        database: &Path,
        keys: &[Hash],
        mut mark: impl FnMut(Hash),
    ) -> Result<()> {
        let mut unique = BTreeSet::new();
        unique.extend(keys.iter().copied());
        for key in unique {
            let layer = Layer::child(database, key, true)?;
            layer.verify()?;
            for schema in &layer.schemas[1..] {
                mark(layer.sql.query_row(
                    &format!("SELECT root FROM {schema}.source_branches WHERE branch_id=1"),
                    [],
                    |r| r.get(0),
                )?);
            }
        }
        Ok(())
    }
}

fn validate(db: &Layer, read_only: &[bool], input: bool) -> Result<()> {
    let next = db.state.next;
    ensure!(
        (4..=LOCAL_COOKIE).contains(&next),
        "invalid source inode count"
    );
    // Use a disk-backed temporary index. A corrupt next_inode must never
    // control a heap allocation, even when checking very large snapshots.
    db.sql.execute_batch("PRAGMA temp_store=FILE; CREATE TEMP TABLE edges(child INTEGER PRIMARY KEY, parent INTEGER NOT NULL); CREATE INDEX temp.by_parent ON edges(parent)")?;
    let _tx = db.sql.unchecked_transaction()?;
    let mut edge = db.sql.prepare("INSERT INTO edges VALUES (?,?)")?;
    let mut edges = 0u64;
    let mut required = 0u64;
    let mut attached = 0u64;
    for id in (1..next).filter(|v| *v != 2) {
        let node = read_inode(db, id)?;
        if id == ROOT {
            ensure!(
                node.mount == 0 && node.read_only && matches!(node.data, Data::Directory(_)),
                "invalid source root"
            );
        } else {
            ensure!(
                node.mount > 0 && read_only.get(node.mount as usize - 1) == Some(&node.read_only),
                "invalid source permissions"
            );
            required += u64::from(input || node.read_only);
        }
        if let Some(origin) = &node.origin {
            ensure!(
                valid_relative(&origin.relative)
                    && (3..LOCAL_COOKIE).contains(&origin.input)
                    && (!input || origin.input == id),
                "invalid source origin"
            );
        } else {
            ensure!(!input || id == ROOT, "missing source origin");
        }
        match node.data {
            Data::Directory(dir) => {
                for cookie in 1..=dir.listing.count {
                    let (name, kind, boundary) = dir.listing.entry(db, cookie)?;
                    ensure!(valid_name(&name) && kind <= 15, "invalid source listing");
                    ensure!(
                        dir.listing.cookie(db, &name)? == Some(cookie),
                        "duplicate source listing"
                    );
                    if cookie == dir.listing.count && !dir.listing.eof {
                        ensure!(boundary, "missing source page boundary");
                    }
                }
                let mut after = String::new();
                let mut count = 0;
                while let Some((name, child)) = dir.next_entry(db, &after)? {
                    ensure!(valid_name(&name), "invalid source name");
                    after = name;
                    let Some(child) = child else { continue };
                    ensure!((3..next).contains(&child), "invalid source child");
                    edge.execute([child, id])
                        .context("duplicate source child")?;
                    edges += 1;
                    let target = read_inode(db, child)?;
                    attached += u64::from(input || target.read_only);
                    count += 1;
                    if id == ROOT {
                        let index = after
                            .strip_prefix("src")
                            .context("invalid mount name")?
                            .parse::<usize>()?;
                        ensure!(
                            index < read_only.len() && after == format!("src{index}"),
                            "invalid mount index"
                        );
                        ensure!(
                            target.mount == index as u64 + 1
                                && !matches!(target.data, Data::Link(_)),
                            "invalid source mount index"
                        );
                    } else {
                        ensure!(target.mount == node.mount, "invalid source parent");
                    }
                }
                ensure!(
                    id != ROOT || count == read_only.len(),
                    "incorrect source mount count"
                );
            }
            Data::File(mut file) => {
                file.validate()?;
                let mut start = 0usize;
                let mut captured = false;
                while start < file.len {
                    let mut first = None;
                    for schema in &db.schemas {
                        let at: Option<usize> = db.sql.prepare_cached(&format!("SELECT min(offset) FROM {schema}.source_extents WHERE branch_id=1 AND inode=? AND offset>=?"))?.query_row(rusqlite::params![id, start], |r| r.get(0))?;
                        if let Some(at) = at {
                            first = Some(at.min(first.unwrap_or(at)));
                        }
                    }
                    let Some(at) = first else { break };
                    if at >= file.len {
                        break;
                    }
                    start = (at / EXTENT_PAGE + 1) * EXTENT_PAGE;
                    file.fetch(db, at, start)?;
                    captured |= !file.extents.is_empty();
                }
                if input {
                    ensure!(
                        file.len == file.base
                            && (!captured || file.observed)
                            && captured == node.origin.is_some_and(|o| o.captured.is_some()),
                        "invalid captured input"
                    );
                }
            }
            Data::Link(target) => ensure!(
                !target.is_empty() && target.len() <= 4095 && !target.contains(&0),
                "invalid source symlink"
            ),
        }
    }
    ensure!(required == attached, "detached source input");
    // Each child has at most one parent. Cycles and detached subtrees
    // therefore cannot be reached by a walk starting at the root.
    let reached: u64 = db.sql.query_row(
        "WITH RECURSIVE tree(id) AS (VALUES(1) UNION ALL SELECT child FROM edges JOIN tree ON parent=tree.id) SELECT count(*)-1 FROM tree",
        [], |r| r.get(0),
    )?;
    ensure!(edges == reached, "invalid source parent");
    Ok(())
}
