use super::*;

impl SourceConfig {
    /// Restore, export and collection share the same validation walk.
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
}

fn validate(db: &Layer, read_only: &[bool], input: bool) -> Result<()> {
    let next = db.state.next;
    ensure!(
        (4..=MAX_INODES).contains(&next),
        "invalid source inode count"
    );
    let mut parents = vec![0u64; next as usize];
    let mut mounts = vec![0u64; next as usize];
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
            if parents[id as usize] == ROOT {
                ensure!(
                    mounts[id as usize] == node.mount,
                    "invalid source mount index"
                )
            }
            mounts[id as usize] = node.mount;
        }
        if let Some(origin) = &node.origin {
            ensure!(
                valid_relative(&origin.relative)
                    && (3..MAX_INODES).contains(&origin.input)
                    && (!input || origin.input == id),
                "invalid source origin"
            );
        } else {
            ensure!(!input || id == ROOT, "missing source origin");
        }
        match node.data {
            Data::Directory(dir) => {
                let mut last = String::new();
                for cookie in 1..=dir.listing.count {
                    let (name, kind) = dir.listing.entry(db, cookie)?;
                    ensure!(
                        valid_name(&name) && name > last && kind <= 15,
                        "invalid source listing"
                    );
                    last = name;
                }
                ensure!(last == dir.listing.last, "incorrect source listing length");
                let mut after = String::new();
                let mut count = 0;
                while let Some((name, child)) = dir.next_entry(db, &after)? {
                    ensure!(valid_name(&name), "invalid source name");
                    after = name;
                    let Some(child) = child else { continue };
                    ensure!(
                        (3..next).contains(&child) && parents[child as usize] == 0,
                        "invalid source child"
                    );
                    parents[child as usize] = id;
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
                        mounts[child as usize] = index as u64 + 1;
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
                !target.is_empty()
                    && target.len() <= 4095
                    && !target.contains(&0)
                    && parents[id as usize] != ROOT,
                "invalid source symlink"
            ),
        }
    }
    let mut checked = vec![false; parents.len()];
    let mut path = Vec::new();
    for id in 3..parents.len() {
        if parents[id] == 0 {
            ensure!(
                !input && !read_only[mounts[id] as usize - 1],
                "detached source input"
            );
            continue;
        }
        let mut pos = id;
        while pos > 1 && !checked[pos] {
            path.push(pos);
            let parent = parents[pos] as usize;
            ensure!(
                parent == 1 || (parent > 1 && mounts[pos] == mounts[parent]),
                "invalid source parent"
            );
            parents[pos] = 0;
            pos = parent;
        }
        for node in path.drain(..) {
            checked[node] = true;
            parents[node] = ROOT;
        }
    }
    Ok(())
}
