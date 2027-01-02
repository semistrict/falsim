//! Run the production FUSE dispatcher against disk-backed SQLite databases.
//! See docs/source-mounts.md for the commands and the guest comparison.
use super::*;
use diesel::connection::SimpleConnection;
use falsim_store::source::layer_path;
use std::sync::Barrier;
use std::time::Instant;

struct Fixture(PathBuf);

impl Fixture {
    fn new(label: &str) -> Result<Self> {
        let path = std::env::temp_dir().join(format!("falsim-fs-{label}-{}", std::process::id()));
        fs::create_dir(&path)?;
        let fixture = Self(path);
        let mut db = falsim_store::connect_sqlite(&fixture.db(), "rwc")?;
        db.batch_execute("PRAGMA journal_mode=WAL")?;
        db.batch_execute(include_str!(
            "../../../falsim-core/migrations/0005_source_objects/up.sql"
        ))?;
        Ok(fixture)
    }

    fn db(&self) -> PathBuf {
        self.0.join(falsim_store::DATABASE)
    }

    fn mount(&self, path: &Path, read_only: bool) -> Result<SourceConfig> {
        SourceConfig::prepare(self.db(), &[(path.to_owned(), read_only)], 0, 0)
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn request(op: u32, id: u64, body: &[u8]) -> Vec<u8> {
    let mut req = vec![0; 40];
    req[..4].copy_from_slice(&(40 + body.len() as u32).to_le_bytes());
    req[4..8].copy_from_slice(&op.to_le_bytes());
    req[16..24].copy_from_slice(&id.to_le_bytes());
    req.extend(body);
    req
}

fn io(op: u32, offset: u64, size: u32) -> Vec<u8> {
    let mut body = vec![0; 40];
    body[8..16].copy_from_slice(&offset.to_le_bytes());
    body[16..20].copy_from_slice(&size.to_le_bytes());
    if op == 16 {
        body.resize(40 + size as usize, 0);
        blake3::hash(&offset.to_le_bytes())
            .as_bytes()
            .iter()
            .cycle()
            .zip(&mut body[40..])
            .for_each(|(a, b)| *b = *a);
    }
    request(op, 3, &body)
}

fn dispatch(fs: &SourceConfig, root: &mut Hash, req: &[u8], errno: i32) -> Result<Vec<u8>> {
    let result = fs
        .request(root, req, Timestamp::default())?
        .context("request bypassed source device")?;
    assert_eq!(le_u32(&result[4..]) as i32, -errno);
    Ok(result)
}

#[test]
fn repeated_requests_reuse_sqlite_connections() -> Result<()> {
    let dir = Fixture::new("reuse")?;
    let path = dir.0.join("data");
    fs::write(&path, b"input")?;
    let fs = dir.mount(&path, false)?;
    let mut root = fs.root;
    let read = io(15, 0, 5);
    let write = io(16, 0, 5);
    let stat = request(3, 3, &[0; 16]);
    let opens = Objects::connection_count();
    assert_eq!(&dispatch(&fs, &mut root, &read, 0)?[16..], b"input");
    for _ in 0..128 {
        dispatch(&fs, &mut root, &stat, 0)?;
        dispatch(&fs, &mut root, &write, 0)?;
        assert_eq!(&dispatch(&fs, &mut root, &read, 0)?[16..], &write[80..]);
    }
    assert_eq!(
        Objects::connection_count() - opens,
        3,
        "one catalog, one input and one guest connection across 385 requests"
    );
    assert_eq!(fs::read(path)?, b"input");
    Ok(())
}

#[derive(Default)]
struct Samples(BTreeMap<String, Vec<u128>>);

impl Samples {
    fn time<T>(&mut self, name: &str, action: impl FnOnce() -> Result<T>) -> Result<T> {
        let start = Instant::now();
        let result = action()?;
        let ns = start.elapsed().as_nanos();
        self.0.entry(name.to_owned()).or_default().push(ns);
        Ok(result)
    }

    fn report(self) {
        for (name, mut values) in self.0 {
            let n = values.len();
            println!("samples,{name},{values:?}");
            values.sort_unstable();
            println!(
                "{name} n={n} p50={}ns p95={}ns",
                values[(n - 1) / 2],
                values[(95 * n).div_ceil(100) - 1]
            );
        }
    }
}

fn branches(fs: &SourceConfig, label: &str, samples: &mut Samples) -> Result<()> {
    let inputs = fs.inputs()?;
    for _ in 0..32 {
        let mut child = fs.clone().with_inputs(inputs);
        samples.time(label, || child.start_branch())?;
        assert_eq!(child.inputs()?, inputs);
        assert_ne!(child.branch, fs.branch);
    }
    Ok(())
}

#[test]
#[ignore = "disk-backed SQLite writer contention benchmark"]
fn sustained_writers() -> Result<()> {
    const ROUNDS: u64 = 128;
    for writers in [1, 4, 8] {
        let dir = Fixture::new("writers")?;
        let path = dir.0.join("wal");
        fs::File::create(&path)?;
        let fs = dir.mount(&path, false)?;
        let mut root = fs.root;
        dispatch(&fs, &mut root, &request(3, 3, &[0; 16]), 0)?;
        let inputs = fs.inputs()?;
        let mut branches = Vec::new();
        for _ in 0..writers {
            let mut child = fs.clone().with_inputs(inputs);
            child.start_branch()?;
            dispatch(&child, &mut root, &request(3, 3, &[0; 16]), 0)?;
            branches.push(child);
        }
        let start = Barrier::new(writers);
        let mut samples = Samples::default();
        let wall = Instant::now();
        std::thread::scope(|scope| -> Result<()> {
            let mut threads = Vec::new();
            for (worker, child) in branches.iter().enumerate() {
                let start = &start;
                threads.push(scope.spawn(move || -> Result<_> {
                    let mut current = root;
                    let mut trial = Samples::default();
                    start.wait();
                    let begin = Instant::now();
                    for round in 0..ROUNDS {
                        for page in 0..16 {
                            let mut req = io(16, (round * 16 + page) * 4096, 4096);
                            req[80] = worker as u8 + 1;
                            dispatch(child, &mut current, &req, 0)?;
                        }
                        trial.time("flush", || child.flush(&current))?;
                    }
                    let elapsed = begin.elapsed().as_nanos();
                    let read = dispatch(child, &mut current, &io(15, 0, 1), 0)?;
                    assert_eq!(read[16], worker as u8 + 1);
                    Ok((elapsed, trial))
                }));
            }
            let mut longest = 0;
            for thread in threads {
                let (elapsed, trial) = thread.join().unwrap()?;
                longest = longest.max(elapsed);
                for (name, values) in trial.0 {
                    samples
                        .0
                        .entry(format!("{name}_{writers}_writers"))
                        .or_default()
                        .extend(values);
                }
            }
            println!(
                "writers={writers} commits={} longest_ns={longest}",
                writers as u64 * ROUNDS
            );
            Ok(())
        })?;
        drop(branches);
        drop(fs);
        println!(
            "writers={writers} through_close_ns={}",
            wall.elapsed().as_nanos()
        );
        samples.report();
    }
    Ok(())
}

#[test]
#[ignore = "disk-backed VirtioFS latency benchmark"]
fn requests() -> Result<()> {
    let dir = Fixture::new("bench")?;
    let mut samples = Samples::default();
    let folder = dir.0.join("src");
    fs::create_dir(&folder)?;
    for count in [0, 10_000] {
        for i in 0..count {
            fs::File::create(folder.join(format!("{i:05}")))?;
        }
        for _ in 0..32 {
            samples.time(&format!("mount_{count}"), || dir.mount(&folder, true))?;
        }
        let fs = dir.mount(&folder, true)?;
        let mut root = fs.root;
        branches(&fs, &format!("fork_{count}_unread"), &mut samples)?;
        if count == 0 {
            continue;
        }
        for i in 0..64 {
            for (kind, name, err) in [
                ("lookup", format!("{i:05}\0"), 0),
                ("missing", format!("missing{i}\0"), 2),
            ] {
                let req = request(1, 3, name.as_bytes());
                let first = samples.time(kind, || dispatch(&fs, &mut root, &req, err))?;
                let again = samples.time(&format!("{kind}_repeat"), || {
                    dispatch(&fs, &mut root, &req, err)
                })?;
                assert_eq!(first, again);
                if err == 0 {
                    let stat = request(3, le_u64(&first[16..]), &[0; 16]);
                    samples.time("getattr", || dispatch(&fs, &mut root, &stat, 0))?;
                }
            }
        }
        let mut offset = 0;
        loop {
            let req = io(28, offset, 4096);
            let page = samples.time("readdir_4k", || dispatch(&fs, &mut root, &req, 0))?;
            if page.len() == 16 {
                break;
            }
            let mut pos = 16;
            while pos < page.len() {
                offset += 1;
                assert_eq!(le_u64(&page[pos + 8..]), offset);
                pos += (24 + le_u32(&page[pos + 16..]) as usize).next_multiple_of(8);
            }
        }
        assert_eq!(offset, count);
        branches(&fs, "fork_10000_listed", &mut samples)?;
    }
    let path = dir.0.join("sparse");
    let file = fs::File::create(&path)?;
    file.set_len(1 << 40)?;
    for size in [1u32, 4096, 65536] {
        let mut data = vec![0; size as usize * 64];
        blake3::Hasher::new()
            .update(&size.to_le_bytes())
            .finalize_xof()
            .fill(&mut data);
        let base = (1u64 << 40) - data.len() as u64;
        file.write_all_at(&data, base)?;
        let fs = dir.mount(&path, true)?;
        let mut root = fs.root;
        dispatch(&fs, &mut root, &request(3, 3, &[0; 16]), 0)?;
        let opens = Objects::connection_count();
        for (i, bytes) in data.chunks(size as usize).enumerate() {
            let req = io(15, base + (i * bytes.len()) as u64, size);
            for phase in ["first", "repeat"] {
                let reply = samples.time(&format!("read_{size}_{phase}"), || {
                    dispatch(&fs, &mut root, &req, 0)
                })?;
                assert_eq!(&reply[16..], bytes);
            }
        }
        assert_eq!(
            Objects::connection_count() - opens,
            0,
            "read loop reopened SQLite"
        );
        let store = Layer::child(&dir.db(), fs.inputs()?, true)?;
        let Data::File(mut data_file) = read_inode(&store, 3)?.data else {
            unreachable!()
        };
        data_file.fetch(&store, base as usize, 1 << 40)?;
        assert_eq!(
            data_file.extents.values().map(|e| e.len).sum::<usize>(),
            data.len()
        );
    }
    for writers in [1, 4] {
        let fs = dir.mount(&path, false)?;
        let start = Barrier::new(writers);
        let elapsed = Instant::now();
        std::thread::scope(|scope| -> Result<()> {
            let mut threads = Vec::new();
            for worker in 0..writers {
                let mut child = fs.clone().with_inputs(fs.inputs()?);
                child.start_branch()?;
                let start = &start;
                threads.push(scope.spawn(move || -> Result<_> {
                    let mut root = child.root;
                    let mut samples = Samples::default();
                    dispatch(&child, &mut root, &request(3, 3, &[0; 16]), 0)?;
                    start.wait();
                    let begin = Instant::now();
                    for i in 0..64 {
                        let mut req = io(16, i * 4096, 4096);
                        req[80] = worker as u8 + 1;
                        let reply =
                            samples.time("write", || dispatch(&child, &mut root, &req, 0))?;
                        assert_eq!(le_u32(&reply[16..]), 4096);
                    }
                    samples.time("flush", || child.flush(&root))?;
                    let duration = begin.elapsed().as_nanos();
                    let read = dispatch(&child, &mut root, &io(15, 0, 1), 0)?;
                    assert_eq!(read[16], worker as u8 + 1);
                    Ok((samples, duration))
                }));
            }
            let mut longest = 0;
            for thread in threads {
                let (trial, duration) = thread.join().unwrap()?;
                longest = longest.max(duration);
                for (name, values) in trial.0 {
                    samples
                        .0
                        .entry(format!("{name}_4k_{writers}_writers"))
                        .or_default()
                        .extend(values);
                }
            }
            println!(
                "writers={writers} writes={} through_flush_ns={longest}",
                writers * 64
            );
            Ok(())
        })?;
        println!("writers={writers} total_with_setup={:?}", elapsed.elapsed());
        let mut root = fs.root;
        assert_eq!(dispatch(&fs, &mut root, &io(15, 0, 1), 0)?[16], 0);
    }
    // Keep the same hot input on a separate device as another branch
    // publishes dirty pages. The reader still queries its own input head.
    let reader = dir.mount(&path, true)?;
    let mut root = reader.root;
    let read = io(15, 0, 4096);
    let expected = dispatch(&reader, &mut root, &read, 0)?;
    for busy in [false, true] {
        let writer = dir.mount(&path, false)?;
        let start = Barrier::new(2);
        std::thread::scope(|scope| -> Result<()> {
            let thread = scope.spawn(|| -> Result<()> {
                let mut current = writer.root;
                start.wait();
                if busy {
                    for i in 0..256 {
                        dispatch(&writer, &mut current, &io(16, i * 4096, 4096), 0)?;
                        if i % 16 == 15 {
                            writer.flush(&current)?;
                        }
                    }
                }
                Ok(())
            });
            start.wait();
            let label = if busy {
                "read_with_writer"
            } else {
                "read_idle"
            };
            for _ in 0..1024 {
                let reply = samples.time(label, || dispatch(&reader, &mut root, &read, 0))?;
                assert_eq!(reply, expected);
            }
            thread.join().unwrap()
        })?;
    }
    samples.report();
    Ok(())
}

#[test]
fn sequential_listing_reuses_one_cursor_and_replays_native_pages() -> Result<()> {
    let dir = Fixture::new("native-pages")?;
    let path = dir.0.join("src");
    fs::create_dir(&path)?;
    fs::create_dir(path.join(".falsim"))?;
    for i in 0..48 {
        let name = format!("{i}{}", "x".repeat(i % 4 * 12));
        fs::write(path.join(name), [])?;
    }
    let native = fs::read_dir(&path)?
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .filter(|name| name != ".falsim")
        .collect::<Vec<_>>();
    let opens = CURSOR_OPENS.get();
    let fs = dir.mount(&path, false)?;
    let mut root = fs.root;
    assert_eq!(CURSOR_OPENS.get(), opens);
    let mut pages = Vec::new();
    let mut offset = 0;
    loop {
        let page = dispatch(&fs, &mut root, &io(28, offset, 96), 0)?;
        pages.push((offset, page.clone()));
        let mut entries = &page[16..];
        if entries.is_empty() {
            break;
        }
        while !entries.is_empty() {
            let len = le_u32(&entries[16..]) as usize;
            assert_eq!(&entries[24..24 + len], native[offset as usize].as_bytes());
            assert_eq!(le_u32(&entries[20..]), REG >> 12);
            offset += 1;
            assert_eq!(le_u64(&entries[8..]), offset);
            entries = &entries[(24 + len).next_multiple_of(8)..];
        }
    }
    assert_eq!(offset as usize, native.len());
    assert_eq!(CURSOR_OPENS.get(), opens + 1);
    let replay = SourceConfig::recorded(dir.db(), fs.root).with_inputs(fs.inputs()?);
    fs::remove_dir_all(path)?;
    for config in [&fs, &replay] {
        let mut root = config.root;
        for (offset, expected) in &pages {
            // A larger buffer must still respect the original page boundaries.
            assert_eq!(
                dispatch(config, &mut root, &io(28, *offset, 4096), 0)?,
                *expected
            );
        }
    }
    assert_eq!(CURSOR_OPENS.get(), opens + 1);
    Ok(())
}

#[test]
fn partial_directory_pages_survive_removal_and_replay() -> Result<()> {
    let dir = Fixture::new("page")?;
    let path = dir.0.join("src");
    fs::create_dir(&path)?;
    for name in ["a", "b", "d"] {
        fs::write(path.join(name), name)?;
    }
    let fs = dir.mount(&path, false)?;
    let mut root = fs.root;
    let first = dispatch(&fs, &mut root, &io(28, 0, 32), 0)?;
    let native = fs::read_dir(&path)?
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect::<Vec<_>>();
    assert_eq!(first[40], native[0].as_bytes()[0]);
    let inputs = fs.inputs()?;
    let store = Layer::child(&dir.db(), inputs, true)?;
    let Data::Directory(names) = read_inode(&store, 3)?.data else {
        unreachable!()
    };
    assert_eq!(names.listing.count, 1);
    assert!(!names.listing.eof);
    fs::remove_file(path.join(&native[1]))?;
    fs::write(path.join("c"), "c")?;
    let name = format!("{}\0", native[0]);
    dispatch(&fs, &mut root, &request(1, 3, name.as_bytes()), 0)?;
    dispatch(&fs, &mut root, &request(10, 3, name.as_bytes()), 0)?;
    let next = dispatch(&fs, &mut root, &io(28, 1, 32), 0)?;
    let expected = fs::read_dir(&path)?
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .find(|n| *n != native[0])
        .unwrap();
    assert_eq!(next[40], expected.as_bytes()[0]);
    let replay = SourceConfig::recorded(dir.db(), fs.root).with_inputs(inputs);
    let mut replay_root = replay.root;
    fs::remove_dir_all(&path)?;
    assert_eq!(
        dispatch(&replay, &mut replay_root, &io(28, 0, 32), 0)?,
        first
    );
    assert!(
        replay
            .request(&mut replay_root, &io(28, 1, 32), Timestamp::default())
            .is_err()
    );
    Ok(())
}

#[test]
fn repeated_syncs_keep_only_the_live_versions_until_snapshot() -> Result<()> {
    let dir = Fixture::new("sync")?;
    let path = dir.0.join("wal");
    fs::File::create(&path)?;
    let fs = dir.mount(&path, false)?;
    let mut current = fs.root;
    let mut write = io(16, 0, 4096);
    write[80..].fill(0);
    let sync = request(20, 3, &[0; 16]);
    let tail = io(16, EXTENT_PAGE as u64, 4096);
    dispatch(&fs, &mut current, &tail, 0)?;

    for i in 0..1024u32 {
        write[80..84].copy_from_slice(&i.to_le_bytes());
        dispatch(&fs, &mut current, &write, 0)?;
        dispatch(&fs, &mut current, &sync, 0)?;
    }
    // A snapshot only publishes the last version.
    assert!(!layer_path(&dir.db(), &current).exists());
    fs.flush(&current)?;
    let db = Layer::child(&dir.db(), current, true)?;
    assert!(db.get(2)?.is_none());
    assert_eq!(db.get(1025)?.unwrap(), &write[80..]);
    let reopened = fs.clone();
    for req in [write, tail] {
        let read = io(15, le_u64(&req[48..]), 4096);
        assert_eq!(
            &dispatch(&reopened, &mut current, &read, 0)?[16..],
            &req[80..]
        );
    }
    Ok(())
}

#[test]
fn private_database_follows_the_selected_root_across_rewind() -> Result<()> {
    let dir = Fixture::new("rewind")?;
    let path = dir.0.join("data");
    fs::File::create(&path)?;
    let fs = dir.mount(&path, false)?;
    let mut current = fs.root;
    let mut write = io(16, 0, 4);
    let read = io(15, 0, 4);
    write[80..].copy_from_slice(b"base");
    dispatch(&fs, &mut current, &write, 0)?;
    fs.flush(&current)?;
    let base = current;
    write[80..].copy_from_slice(b"edit");
    dispatch(&fs, &mut current, &write, 0)?;
    fs.flush(&current)?;
    let edited = current;
    for (key, expected) in [(base, b"base"), (edited, b"edit"), (base, b"base")] {
        current = key;
        assert_eq!(&dispatch(&fs, &mut current, &read, 0)?[16..], expected);
    }
    dispatch(&fs, &mut current, &io(16, 4, 1), 0)?;
    fs.flush(&current)?;
    assert_eq!(&dispatch(&fs, &mut current, &read, 0)?[16..], b"base");
    Ok(())
}

#[test]
fn failed_flush_keeps_private_pages_and_forks_read_their_own_edits() -> Result<()> {
    let dir = Fixture::new("flush")?;
    let path = dir.0.join("large");
    fs::File::create(&path)?.set_len(1 << 40)?;
    let fs = dir.mount(&path, false)?;
    let mut parent = fs.root;
    let offset = (1u64 << 40) - EXTENT_PAGE as u64 - 1;
    let write = io(16, offset, 4);
    let read = io(15, offset, 4);
    dispatch(&fs, &mut parent, &write, 0)?;
    let blocked = layer_path(&dir.db(), &parent);
    fs::create_dir(&blocked)?;
    // Guest syncs must stay local even when publishing a snapshot would fail.
    dispatch(&fs, &mut parent, &request(20, 3, &[0; 16]), 0)?;
    dispatch(&fs, &mut parent, &request(30, ROOT, &[0; 16]), 0)?;
    assert_eq!(&dispatch(&fs, &mut parent, &read, 0)?[16..], &write[80..]);
    assert!(fs.flush(&parent).is_err());
    assert_eq!(&dispatch(&fs, &mut parent, &read, 0)?[16..], &write[80..]);
    fs::remove_dir(blocked)?;
    fs.flush(&parent)?;
    let mut sibling = fs.clone().with_inputs(fs.inputs()?);
    sibling.start_branch()?;
    let mut child = parent;
    let mut edit = write.clone();
    edit[80..].copy_from_slice(b"fork");
    dispatch(&sibling, &mut child, &edit, 0)?;
    assert_eq!(&dispatch(&sibling, &mut child, &read, 0)?[16..], b"fork");
    assert_eq!(&dispatch(&fs, &mut parent, &read, 0)?[16..], &write[80..]);
    let mut host = [1; 4];
    fs::File::open(&path)?.read_exact_at(&mut host, offset)?;
    assert_eq!(host, [0; 4]);
    let mut truncate = [0; 88];
    truncate[0] = 8;
    for len in [offset + 1, offset + 4] {
        truncate[16..24].copy_from_slice(&len.to_le_bytes());
        dispatch(&sibling, &mut child, &request(4, 3, &truncate), 0)?;
    }
    assert_eq!(&dispatch(&sibling, &mut child, &read, 0)?[16..], b"f\0\0\0");
    Ok(())
}

#[test]
fn deep_snapshots_preserve_private_edits_and_replay_identity() -> Result<()> {
    let dir = Fixture::new("ancestry")?;
    let path = dir.0.join("a ?#% file");
    fs::write(&path, [42; 64])?;
    let source = dir.mount(&path, false)?;
    let mut root = source.root;
    let mut steps = Vec::new();
    for i in 0..20 {
        let read = io(15, 63 - i, 1);
        let mut write = io(16, i, 1);
        write[80] = i as u8;
        assert_eq!(dispatch(&source, &mut root, &read, 0)?[16], 42);
        dispatch(&source, &mut root, &write, 0)?;
        source.flush(&root)?;
        let inputs = source.inputs()?;
        steps.push((read, write, root, inputs));
    }
    fs::remove_file(path)?;
    let replay = SourceConfig::recorded(dir.db(), source.root).with_inputs(source.inputs()?);
    let mut replay_root = replay.root;
    for (read, write, key, inputs) in &steps {
        assert_eq!(dispatch(&replay, &mut replay_root, read, 0)?[16], 42);
        dispatch(&replay, &mut replay_root, write, 0)?;
        assert_eq!(replay_root, *key);
        let saved = SourceConfig::recorded(dir.db(), source.root).with_inputs(*inputs);
        saved.visit(&BTreeSet::from([*key]), &[false], None, |_| {})?;
        let mut current = *key;
        assert_eq!(dispatch(&saved, &mut current, read, 0)?[16], 42);
        let offset = le_u64(&write[48..]);
        assert_eq!(
            dispatch(&saved, &mut current, &io(15, offset, 1), 0)?[16],
            offset as u8
        );
    }
    Ok(())
}

#[test]
fn private_writes_and_seals_do_not_wait_for_catalog_writer() -> Result<()> {
    let dir = Fixture::new("busy")?;
    let path = dir.0.join("input");
    fs::write(&path, b"abc")?;
    let source = dir.mount(&path, false)?;
    let mut root = source.root;
    let mut catalog = falsim_store::connect_sqlite(&dir.db(), "rw")?;
    catalog.batch_execute("BEGIN IMMEDIATE")?;
    let write = io(16, 0, 1);
    dispatch(&source, &mut root, &write, 0)?;
    source.flush(&root)?;
    assert_eq!(
        dispatch(&source, &mut root, &io(15, 0, 1), 0)?[16],
        write[80]
    );
    catalog.batch_execute("ROLLBACK")?;
    Ok(())
}

#[test]
fn rejected_edit_rolls_back_its_bytes_and_keeps_prior_writes() -> Result<()> {
    let dir = Fixture::new("rollback")?;
    let path = dir.0.join("file");
    fs::write(&path, b"host")?;
    let source = dir.mount(&path, false)?;
    let mut root = source.root;
    let mut write = io(16, 0, 4);
    write[80..].copy_from_slice(b"kept");
    dispatch(&source, &mut root, &write, 0)?;
    let before = root;
    let sql = |statement: &str| -> Result<()> {
        let guard = source.requests.0.lock().unwrap();
        let layer = guard.as_ref().unwrap().guest.as_ref().unwrap();
        layer.sql.execute_batch(statement)?;
        Ok(())
    };
    sql(
        "CREATE TEMP TRIGGER reject BEFORE INSERT ON source_inodes BEGIN SELECT RAISE(ABORT, 'write failed'); END",
    )?;
    write[80..].copy_from_slice(b"lost");
    assert!(
        source
            .request(&mut root, &write, Timestamp::default())
            .is_err()
    );
    assert_eq!(root, before);
    sql("DROP TRIGGER reject")?;
    assert_eq!(
        &dispatch(&source, &mut root, &io(15, 0, 4), 0)?[16..],
        b"kept"
    );
    source.flush(&root)?;
    let db = Layer::child(&dir.db(), root, true)?;
    assert!(db.get(2)?.is_none());
    dispatch(&source, &mut root, &write, 0)?;
    assert_eq!(
        &dispatch(&source, &mut root, &io(15, 0, 4), 0)?[16..],
        b"lost"
    );
    Ok(())
}

#[test]
fn consolidation_keeps_the_base_and_masks_truncated_pages() -> Result<()> {
    let dir = Fixture::new("cut")?;
    let path = dir.0.join("file");
    fs::File::create(&path)?;
    let source = dir.mount(&path, false)?;
    let mut root = source.root;
    let mut first = io(16, 0, 4);
    first[80..].copy_from_slice(b"base");
    dispatch(&source, &mut root, &first, 0)?;
    let tail = EXTENT_PAGE as u64;
    dispatch(&source, &mut root, &io(16, tail, 4), 0)?;
    source.flush(&root)?;
    let base = root;
    let path = layer_path(&dir.db(), &base);
    let original = fs::read(&path)?;
    for size in [4, tail + 4] {
        let mut body = [0; 88];
        body[0] = 8;
        body[16..24].copy_from_slice(&size.to_le_bytes());
        dispatch(&source, &mut root, &request(4, 3, &body), 0)?;
        source.flush(&root)?;
    }
    for i in 0..17 {
        dispatch(&source, &mut root, &io(16, 8 + i, 1), 0)?;
        source.flush(&root)?;
        assert_eq!(
            &dispatch(&source, &mut root, &io(15, 0, 4), 0)?[16..],
            b"base"
        );
        assert_eq!(
            &dispatch(&source, &mut root, &io(15, tail, 4), 0)?[16..],
            &[0; 4]
        );
    }
    assert_eq!(fs::read(path)?, original);
    let saved = SourceConfig::recorded(dir.db(), source.root).with_inputs(source.inputs()?);
    let mut layers = BTreeSet::new();
    saved.visit(&BTreeSet::from([root]), &[false], None, |k| {
        layers.insert(k);
    })?;
    assert!(layers.contains(&base));
    Ok(())
}

#[test]
fn guest_times_use_recorded_metadata_and_virtual_time() -> Result<()> {
    let dir = Fixture::new("times")?;
    let path = dir.0.join("source");
    fs::write(&path, b"input")?;
    let source = dir.mount(&path, false)?;
    let file = fs::File::open(&path)?;
    file.set_modified(std::time::UNIX_EPOCH + std::time::Duration::new(123, 456))?;
    let host = Times::host(&file.metadata()?);
    let mut root = source.root;
    let stat = request(3, 3, &[0; 16]);
    let times = |reply: &[u8]| {
        let stamp = |i: usize| Timestamp {
            seconds: le_u64(&reply[56 + i * 8..]) as i64,
            nanos: le_u32(&reply[80 + i * 4..]),
        };
        assert_eq!(stamp(0), stamp(1), "FUSE atime must equal mtime");
        Times {
            modified: stamp(1),
            changed: stamp(2),
        }
    };
    assert_eq!(times(&dispatch(&source, &mut root, &stat, 0)?), host);
    let read = io(15, 0, 5);
    dispatch(&source, &mut root, &read, 0)?;
    assert_eq!(times(&dispatch(&source, &mut root, &stat, 0)?), host);
    let inputs = source.inputs()?;
    fs::remove_file(&path)?;
    let replay = SourceConfig::recorded(dir.db(), source.root).with_inputs(inputs);
    let now = Timestamp::guest(1000, 2_000_000_017);
    let write = io(16, 0, 2);
    let mut replay_root = replay.root;
    for (fs, key) in [(&source, &mut root), (&replay, &mut replay_root)] {
        assert_eq!(times(&dispatch(fs, key, &stat, 0)?), host);
        fs.request(key, &write, now)?;
        let mut expected = host;
        expected.touch(now);
        assert_eq!(times(&dispatch(fs, key, &stat, 0)?), expected);
        let mut body = [0; 88];
        body[..4].copy_from_slice(&(16u32 | 32 | 128).to_le_bytes());
        body[40..48].copy_from_slice(&(-17i64).to_le_bytes());
        body[60..64].copy_from_slice(&1_000_000_000u32.to_le_bytes());
        let before = *key;
        dispatch(fs, key, &request(4, 3, &body), 22)?;
        assert_eq!(*key, before);
        body[60..64].copy_from_slice(&987_654_321u32.to_le_bytes());
        fs.request(key, &request(4, 3, &body), now)?;
        expected.modified = Timestamp {
            seconds: -17,
            nanos: 987_654_321,
        };
        assert_eq!(times(&dispatch(fs, key, &stat, 0)?), expected);
    }
    assert_eq!(root, replay_root);
    source.flush(&root)?;
    assert_eq!(
        times(&dispatch(&source.clone(), &mut root, &stat, 0)?)
            .modified
            .seconds,
        -17
    );

    // Reading a mounted directory after its mtime updates host atime under
    // relatime; because FUSE does not store atime, boot-layer identity is unchanged.
    let sub = dir.0.join("dir_mount");
    fs::create_dir_all(&sub)?;
    fs::write(sub.join("a"), b"1")?;
    let before_root = dir.mount(&sub, true)?.root;
    let _entries: Vec<_> = fs::read_dir(&sub)?.collect();
    let after_root = dir.mount(&sub, true)?.root;
    assert_eq!(before_root, after_root);
    Ok(())
}

#[test]
fn local_reopen_checks_data_on_access_and_full_validation_checks_everything() -> Result<()> {
    let dir = Fixture::new("lazy-open")?;
    let path = dir.0.join("file");
    fs::write(&path, b"abcdefgh")?;
    let source = dir.mount(&path, true)?;
    let mut root = source.root;
    dispatch(&source, &mut root, &io(15, 0, 4), 0)?;
    dispatch(&source, &mut root, &io(15, 4, 4), 0)?;
    let inputs = source.inputs()?;
    drop(source);
    let db = rusqlite::Connection::open(layer_path(&dir.db(), &inputs))?;
    assert_eq!(
        db.execute(
            "UPDATE source_objects SET data=x'00000000' WHERE blob_id=2",
            []
        )?,
        1
    );
    drop(db);
    fs::remove_file(path)?;
    let offline = SourceConfig::recorded(dir.db(), root).with_inputs(inputs);
    offline.check_roots(&BTreeSet::new(), &[true])?;
    assert!(offline.check_roots(&BTreeSet::new(), &[false]).is_err());
    assert_eq!(
        &dispatch(&offline, &mut root, &io(15, 0, 4), 0)?[16..],
        b"abcd"
    );
    assert!(dispatch(&offline, &mut root, &io(15, 4, 4), 0).is_err());
    assert!(
        offline
            .visit(&BTreeSet::new(), &[true], None, |_| {})
            .is_err()
    );
    Ok(())
}

#[test]
fn allocation_and_directory_cookies_cross_a_million_inodes() -> Result<()> {
    let dir = Fixture::new("inode-range")?;
    let path = dir.0.join("src");
    fs::create_dir(&path)?;
    let fs = dir.mount(&path, false)?;
    let mut root = fs.root;
    dispatch(&fs, &mut root, &request(3, 3, &[0; 16]), 0)?;
    // Jump the allocator to the boundary without creating a million fixtures.
    {
        let mut guard = fs.requests.0.lock().unwrap();
        let guest = guard.as_mut().unwrap().guest.as_mut().unwrap();
        guest.state.next = 999_999;
    }
    for i in 0..3 {
        let mut body = vec![0; 16];
        body.extend(format!("f{i}\0").as_bytes());
        let created = dispatch(&fs, &mut root, &request(35, 3, &body), 0)?;
        let id = le_u64(&created[16..]);
        assert_eq!(id, 999_999 + i);
        dispatch(&fs, &mut root, &request(14, id, &[0; 8]), 0)?;
    }
    fs.flush(&root)?;
    let fs = fs.clone();
    let first = dispatch(&fs, &mut root, &io(28, 0, 64), 0)?;
    assert_eq!(first.len(), 16 + 64);
    let cookie = le_u64(&first[56..]);
    assert_eq!(cookie, LOCAL_COOKIE + 1_000_000);
    let page = dispatch(&fs, &mut root, &io(28, cookie, 32), 0)?;
    assert_eq!(page.len(), 16 + 32);
    assert_eq!(le_u64(&page[16..]), 1_000_001);
    assert_eq!(le_u64(&page[24..]), LOCAL_COOKIE + 1_000_001);
    Ok(())
}

#[test]
fn identical_writes_get_independent_integer_ids_across_forks() -> Result<()> {
    let dir = Fixture::new("blob-ids")?;
    let path = dir.0.join("file");
    fs::write(&path, b"")?;
    let source = dir.mount(&path, false)?;
    let mut base = source.root;
    for offset in [0, 4] {
        let mut write = io(16, offset, 4);
        write[80..].copy_from_slice(b"same");
        dispatch(&source, &mut base, &write, 0)?;
    }
    source.flush(&base)?;
    let layer = Layer::child(&dir.db(), base, true)?;
    assert_eq!(layer.get(1)?.unwrap(), b"same");
    assert_eq!(layer.get(2)?.unwrap(), b"same");
    let mut roots = BTreeSet::new();
    for value in [b"left", b"rght"] {
        let mut child = source.clone().with_inputs(source.inputs()?);
        child.start_branch()?;
        let mut key = base;
        let mut write = io(16, 4, 4);
        write[80..].copy_from_slice(value);
        dispatch(&child, &mut key, &write, 0)?;
        child.flush(&key)?;
        assert!(roots.insert(key));
        let layer = Layer::child(&dir.db(), key, true)?;
        assert_eq!(layer.get(1)?.unwrap(), b"same");
        assert_eq!(layer.get(3)?.unwrap(), value);
    }
    let portable = Fixture::new("blob-portable")?;
    let dest = Objects::open(&portable.db(), true)?;
    source.visit(&roots, &[false], Some(&dest), |_| {})?;
    let imported = SourceConfig::recorded(portable.db(), source.root);
    imported.visit(&roots, &[false], None, |_| {})?;
    Ok(())
}

#[test]
fn finished_fork_keeps_only_prefix_ranges_names_and_listing_pages() -> Result<()> {
    let dir = Fixture::new("prefix")?;
    let path = dir.0.join("src");
    fs::create_dir(&path)?;
    fs::write(path.join("a"), b"parent")?;
    fs::write(path.join("b"), b"parent")?;
    let mut names = fs::read_dir(&path)?;
    let early = names.next().unwrap()?.file_name().into_string().unwrap();
    let late = names.next().unwrap()?.file_name().into_string().unwrap();
    fs::write(path.join(&early), b"abcdef")?;
    let original = dir.mount(&path, false)?;
    let mut root = original.root;
    let lookup = request(1, 3, format!("{early}\0").as_bytes());
    let missing = request(1, 3, b"missing\0");
    let first = io(28, 0, 32);
    let second = io(28, 1, 32);
    let mut start = io(15, 0, 2);
    start[16..24].copy_from_slice(&4u64.to_le_bytes());
    let mut full = io(15, 0, 8);
    full[16..24].copy_from_slice(&4u64.to_le_bytes());
    let mut prefix = Vec::new();
    for (req, errno) in [(&lookup, 0), (&missing, 2), (&first, 0), (&start, 0)] {
        prefix.push((req, dispatch(&original, &mut root, req, errno)?));
    }
    let before = root;
    assert_eq!(
        dispatch(&original, &mut root, &second, 0)?[40],
        late.as_bytes()[0]
    );
    assert_eq!(&dispatch(&original, &mut root, &full, 0)?[16..], b"abcdef");
    let later = request(1, 3, b"z\0");
    dispatch(&original, &mut root, &later, 2)?;
    let parent = SourceConfig::recorded(dir.db(), original.root).with_inputs(original.inputs()?);
    let mut fork = parent.clone();
    fork.fork_at(5);
    fork.start_branch()?;
    fs::write(path.join(&early), b"01234567")?;
    fs::remove_file(path.join(&late))?;
    fs::write(path.join("c"), b"fork")?;
    fs::write(path.join("missing"), b"still missing")?;
    let mut child = fork.root;
    for (req, reply) in &prefix {
        assert_eq!(
            fork.request_at(&mut child, req, Timestamp::default(), 5)?
                .unwrap(),
            *reply
        );
    }
    assert_eq!(child, before);
    let mut run = |req: &[u8]| -> Result<Vec<u8>> {
        fork.request_at(&mut child, req, Timestamp::default(), 6)?
            .context("no reply")
    };
    assert_eq!(le_u32(&run(&missing)?[4..]) as i32, -2);
    assert_eq!(&run(&full)?[16..], b"ab2345");
    assert_eq!(run(&second)?[40], b'c');
    fs::write(path.join("z"), b"now present")?;
    assert_eq!(le_u32(&run(&later)?[4..]), 0);
    let saved = SourceConfig::recorded(dir.db(), fork.root).with_inputs(fork.inputs()?);
    fs::remove_dir_all(path)?;
    for (config, name, data, errno) in [
        (parent, late.as_bytes()[0], b"abcdef", 2),
        (saved, b'c', b"ab2345", 0),
    ] {
        let mut root = config.root;
        for (req, reply) in &prefix {
            assert_eq!(
                config
                    .request(&mut root, req, Timestamp::default())?
                    .unwrap(),
                *reply
            );
        }
        assert_eq!(&dispatch(&config, &mut root, &full, 0)?[16..], data);
        assert_eq!(dispatch(&config, &mut root, &second, 0)?[40], name);
        dispatch(&config, &mut root, &later, errno)?;
    }
    Ok(())
}
