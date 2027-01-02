// The store against a temporary directory: pages come back as they
// went in, a page is stored once however often it is put, zero pages
// cost nothing, and everything survives reopening.
use super::*;

const PAGE: usize = 4096;

/// A copy of the open file, such as a child spawned by another thread
/// has until it starts its program, does not keep the lock once its
/// holder lets go, unless the copy is there to keep it.
#[test]
fn a_lock_let_go_is_free_whoever_has_a_copy_of_its_file() {
    let path = std::env::temp_dir().join(format!("falsim-lock-{}", std::process::id()));

    let lock = open_lock(&path).unwrap();
    lock.try_lock().unwrap();
    let copy = lock.try_clone().unwrap();
    assert!(open_lock(&path).unwrap().try_lock().is_err());
    drop(lock);
    open_lock(&path).unwrap().try_lock().unwrap();
    drop(copy);

    let lock = open_inherited_lock(&path).unwrap();
    lock.try_lock().unwrap();
    let inherited = lock.try_clone().unwrap();
    drop(lock);
    assert!(open_lock(&path).unwrap().try_lock().is_err());
    drop(inherited);
    open_lock(&path).unwrap().try_lock().unwrap();

    fs::remove_file(&path).unwrap();
}
thread_local! {
    /// Whether the next append to a pack on this thread writes half of
    /// its bytes and fails, as a disk that fills up does.
    static CUT_SHORT: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}
/// Writes half of `bytes` to `file` and fails, if a test on this
/// thread asked for that.
pub(super) fn cut_short(file: &mut impl Write, bytes: &[u8]) -> std::io::Result<()> {
    if !CUT_SHORT.replace(false) {
        return Ok(());
    }
    file.write_all(&bytes[..bytes.len() / 2])?;
    Err(std::io::Error::other("the disk is full"))
}
/// The index's map hashes a page's key to the key's first eight bytes,
/// which BLAKE3 already makes uniform, rather than hashing 32 bytes
/// again; two keys that differ there land apart.
#[test]
fn a_page_key_hashes_to_its_first_eight_bytes() {
    use std::hash::BuildHasher;
    let build = PageHashes::default();
    let key = Store::hash(b"some page");
    let first = u64::from_le_bytes(key[..8].try_into().expect("eight bytes"));
    assert_eq!(build.hash_one(key), first);
    assert_ne!(build.hash_one(Store::hash(b"another page")), first);
}

fn tmp(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("falsim-store-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    dir
}

fn page(fill: u8) -> Vec<u8> {
    let mut p = vec![0u8; PAGE];
    p[..64].fill(fill);
    p
}

#[test]
fn one_set_byte_anywhere_makes_a_page_not_zero() {
    // A page of zeros is zero and hashes to ZERO_PAGE. Setting any one
    // byte of it, at each offset in turn, makes it not zero, as does
    // one in the bytes past the last whole block of a length that is
    // not a multiple of the block.
    let mut bytes = vec![0u8; PAGE];
    assert!(is_zero(&bytes));
    assert_eq!(Store::hash(&bytes), ZERO_PAGE);
    for at in 0..PAGE {
        bytes[at] = 1;
        assert!(!is_zero(&bytes), "byte {at} set");
        assert_ne!(Store::hash(&bytes), ZERO_PAGE, "byte {at} set");
        bytes[at] = 0;
    }
    let short = PAGE - 1;
    bytes[short - 1] = 0x80;
    assert!(!is_zero(&bytes[..short]));
    assert!(is_zero(&bytes[..short - 1]));
    assert!(is_zero(&[]));
}
#[test]
fn round_trips_and_deduplicates() {
    let dir = tmp("dedup");
    let mut store = Store::open(&dir).unwrap();
    let a = store.put(&page(1)).unwrap();
    let b = store.put(&page(2)).unwrap();
    assert_eq!(store.put(&page(1)).unwrap(), a);
    assert_eq!(store.stats().pages, 2);

    let mut out = vec![0u8; PAGE];
    store.get(&b, &mut out).unwrap();
    assert_eq!(out, page(2));

    assert_eq!(store.put(&vec![0u8; PAGE]).unwrap(), ZERO_PAGE);
    assert_eq!(store.stats().pages, 2);
    fs::remove_dir_all(&dir).unwrap();
}

/// A page of bytes from a xorshift generator seeded with `seed`, which
/// zstd cannot shrink, so a few of them fill a pack.
fn noise(seed: u64) -> Vec<u8> {
    let mut state = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
    let mut p = Vec::with_capacity(PAGE);
    while p.len() < PAGE {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        p.extend_from_slice(&state.to_le_bytes());
    }
    p
}

/// How many pages `a_keyframes_pages` holds before the ones it
/// repeats: enough to fill several packs of the tests' PACK_MAX and
/// several batches of COMPRESS_BATCH.
const KEYFRAME_PAGES: u64 = 96;

/// The pages a keyframe might hold, in its order: zeros, pages that
/// compress well and pages that do not, some of them twice.
fn a_keyframes_pages() -> Vec<Vec<u8>> {
    let mut pages = Vec::new();
    for i in 0..KEYFRAME_PAGES {
        match i % 4 {
            0 => pages.push(vec![0u8; PAGE]),
            1 => pages.push(page(i as u8)),
            _ => pages.push(noise(i)),
        }
        if i % 5 == 0 {
            pages.push(noise(i / 2));
        }
    }
    pages
}

/// `pages` as the slices `put_all` takes.
fn slices(pages: &[Vec<u8>]) -> Vec<&[u8]> {
    pages.iter().map(Vec::as_slice).collect()
}

/// Every file of the store in `dir` and its bytes, by path.
fn files(dir: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    let mut files = Vec::new();
    let mut dirs = vec![dir.to_path_buf()];
    while let Some(d) = dirs.pop() {
        for entry in fs::read_dir(&d).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                dirs.push(path);
                continue;
            }
            let bytes = fs::read(&path).unwrap();
            files.push((path.strip_prefix(dir).unwrap().to_path_buf(), bytes));
        }
    }
    files.sort();
    files
}

#[test]
fn pages_put_at_once_are_stored_as_put_one_at_a_time() {
    // The same pages, a third of them already stored, go into one
    // store a page at a time and into another all at once, which
    // hashes and compresses them on several threads. The hashes agree,
    // and the two stores' packs hold the same bytes, so a
    // keyframe writes what it wrote before its pages were spread over
    // threads.
    let one = tmp("batch-one");
    let all = tmp("batch-all");
    let pages = a_keyframes_pages();
    let stored = &pages[..pages.len() / 3];

    let mut by_one = Store::open(&one).unwrap();
    let hashes_one: Vec<Hash> = pages.iter().map(|p| by_one.put(p).unwrap()).collect();
    by_one.sync().unwrap();

    let mut by_all = Store::open(&all).unwrap();
    by_all.put_all(&slices(stored)).unwrap();
    let hashes_all = by_all.put_all(&slices(&pages)).unwrap();
    by_all.sync().unwrap();

    assert_eq!(hashes_all, hashes_one);
    let packs = fs::read_dir(all.join("packs")).unwrap().count();
    assert!(packs > 2, "the pages fill only {packs} packs");
    assert_eq!(files(&all.join("packs")), files(&one.join("packs")));

    // Every page reads back from the store that took them at once.
    let mut out = vec![0u8; PAGE];
    for (p, hash) in pages.iter().zip(&hashes_all) {
        by_all.get(hash, &mut out).unwrap();
        assert_eq!(&out, p);
    }
    fs::remove_dir_all(&one).unwrap();
    fs::remove_dir_all(&all).unwrap();
}

#[test]
fn pages_put_after_a_pack_took_only_some_read_back() {
    // A put whose pack takes half of its pages' bytes fails. The same
    // store then puts the pages again, and each reads back as it went
    // in: the pages that follow the cut-short bytes are named where
    // they are, not where the pack's length before the failure said.
    let dir = tmp("cut-short");
    let pages = a_keyframes_pages();
    let mut store = Store::open(&dir).unwrap();
    store.put(&noise(u64::MAX)).unwrap();

    CUT_SHORT.set(true);
    assert!(store.put_all(&slices(&pages)).is_err());
    let hashes = store.put_all(&slices(&pages)).unwrap();
    let mut out = vec![0u8; PAGE];
    for (p, hash) in pages.iter().zip(&hashes) {
        store.get(hash, &mut out).unwrap();
        assert_eq!(&out, p);
    }
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn pages_hashed_at_once_hash_as_one_at_a_time() {
    // Hashing a keyframe's pages on several threads names each page
    // as hashing it alone does, in the pages' order.
    let pages = a_keyframes_pages();
    let one: Vec<Hash> = pages.iter().map(|p| Store::hash(p)).collect();
    assert_eq!(Store::hash_all(&slices(&pages)), one);
}
#[test]
fn stores_open_side_by_side_share_pages() {
    // Two stores open on one directory at once, as two falsim
    // processes would have them: opening the second does not wait for
    // the first to close, they share the open pack, and a page
    // one puts is there for the other to read, and for any store
    // opened later.
    let dir = tmp("side-by-side");
    let mut first = Store::open(&dir).unwrap();
    let opened = {
        let dir = dir.clone();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || tx.send(Store::open(&dir).unwrap()).unwrap());
        // Generous, so a loaded build machine does not fail it; a store
        // that waited for the first to close would wait forever.
        rx.recv_timeout(std::time::Duration::from_secs(60))
    };
    let mut second = opened.expect("the second store waited for the first to close");

    let a = first.put(&page(1)).unwrap();
    let b = second.put(&page(2)).unwrap();
    let c = first.put(&page(3)).unwrap();
    let mut out = vec![0u8; PAGE];
    second.get(&a, &mut out).unwrap();
    assert_eq!(out, page(1));
    first.get(&b, &mut out).unwrap();
    assert_eq!(out, page(2));

    let packs = fs::read_dir(dir.join("packs")).unwrap().count();
    assert_eq!(packs, 1);
    drop((first, second));

    let later = Store::open(&dir).unwrap();
    for (hash, fill) in [(a, 1), (b, 2), (c, 3)] {
        later.get(&hash, &mut out).unwrap();
        assert_eq!(out, page(fill));
    }
    fs::remove_dir_all(&dir).unwrap();
}
fn put_pages(store: &mut Store, first: u8, n: u8) -> Vec<Hash> {
    (first..first + n)
        .map(|f| store.put(&page(f)).unwrap())
        .collect()
}
fn live(hashes: &[Hash]) -> PageSet {
    hashes.iter().copied().collect()
}
#[test]
fn collecting_keeps_the_live_pages_and_removes_the_rest() {
    // Six pages in one pack, two of them live. A dry run counts four
    // pages and the bytes their frames take, and
    // changes nothing; collecting then frees exactly that, and a store
    // opened after reads the two live pages and has no other.
    let dir = tmp("collect");
    let hashes = {
        let mut store = Store::open(&dir).unwrap();
        put_pages(&mut store, 1, 6)
    };
    let keep = live(&[hashes[1], hashes[4]]);
    let before = on_disk(&dir);

    let collector = Collector::lock(&dir)
        .unwrap()
        .expect("no one has the store open");
    let counted = collector.collect(&keep, Act::DryRun).unwrap();
    assert_eq!(counted.pages, 4);
    assert!(counted.bytes > 0);
    assert_eq!(on_disk(&dir), before);

    let collected = collector.collect(&keep, Act::Remove).unwrap();
    assert_eq!(collected, counted);
    assert_eq!(on_disk(&dir), before - collected.bytes);
    drop(collector);

    let store = Store::open(&dir).unwrap();
    assert_eq!(store.stats().pages, 2);
    let mut out = vec![0u8; PAGE];
    for (i, hash) in hashes.iter().enumerate() {
        if keep.contains(hash) {
            store.get(hash, &mut out).unwrap();
            assert_eq!(out, page(i as u8 + 1));
        } else {
            assert!(!store.contains(hash));
        }
    }
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn a_collected_store_takes_new_pages() {
    // After a collection, a writer appends to the store as before, and
    // the pages it adds and the ones kept all read back.
    let dir = tmp("collect-then-put");
    let hashes = {
        let mut store = Store::open(&dir).unwrap();
        put_pages(&mut store, 1, 3)
    };
    let collector = Collector::lock(&dir).unwrap().unwrap();
    collector.collect(&live(&hashes[..1]), Act::Remove).unwrap();
    drop(collector);

    let more = {
        let mut store = Store::open(&dir).unwrap();
        put_pages(&mut store, 10, 2)
    };
    let store = Store::open(&dir).unwrap();
    let mut out = vec![0u8; PAGE];
    for (hash, fill) in [(hashes[0], 1), (more[0], 10), (more[1], 11)] {
        store.get(&hash, &mut out).unwrap();
        assert_eq!(out, page(fill));
    }
    assert_eq!(store.stats().pages, 3);
    fs::remove_dir_all(&dir).unwrap();
}
#[test]
fn a_page_with_damaged_compressed_frame_reports_store_damage() {
    let dir = tmp("damaged-zstd-frame");
    let h = {
        let mut store = Store::open(&dir).unwrap();
        put_pages(&mut store, 7, 1)[0]
    };
    let pack = dir.join("packs/00000000.pack");
    let mut bytes = fs::read(&pack).unwrap();
    bytes[0] ^= 0xff;
    fs::write(&pack, &bytes).unwrap();

    let store = Store::open(&dir).unwrap();
    let mut out = vec![0u8; PAGE];
    let err = store.get(&h, &mut out).unwrap_err();
    let msg = format!("{err:#}");
    assert!(msg.contains("in the store is damaged"), "{msg}");
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn a_store_opened_during_a_collection_writes_to_the_new_index() {
    // A store opened while a collector has the store to itself waits
    // for the collection to end, then appends to the index the
    // collector left, not the one it renamed over: a page it puts reads
    // back from a store opened afterwards. The opener starts before the
    // collection, and the sleep gives it time to reach the lock.
    let dir = tmp("open-during-collect");
    let hashes = {
        let mut store = Store::open(&dir).unwrap();
        put_pages(&mut store, 1, 3)
    };
    let collector = Collector::lock(&dir).unwrap().unwrap();
    let opener = {
        let dir = dir.clone();
        std::thread::spawn(move || {
            let mut store = Store::open(&dir).unwrap();
            put_pages(&mut store, 20, 1)[0]
        })
    };
    std::thread::sleep(OPENER_WAIT);
    collector.collect(&live(&hashes[..1]), Act::Remove).unwrap();
    drop(collector);
    let added = opener.join().unwrap();

    let store = Store::open(&dir).unwrap();
    let mut out = vec![0u8; PAGE];
    store.get(&added, &mut out).unwrap();
    assert_eq!(out, page(20));
    fs::remove_dir_all(&dir).unwrap();
}

/// How long a test gives a thread opening a store to reach its lock.
const OPENER_WAIT: std::time::Duration = std::time::Duration::from_millis(200);

#[test]
fn a_store_whose_pages_all_live_is_left_as_it_is() {
    // Nothing to remove: no page counted, no byte freed, no file
    // rewritten.
    let dir = tmp("collect-nothing");
    let hashes = {
        let mut store = Store::open(&dir).unwrap();
        put_pages(&mut store, 1, 3)
    };
    let before = fs::read(dir.join(DATABASE)).unwrap();
    let collector = Collector::lock(&dir).unwrap().unwrap();
    let collected = collector.collect(&live(&hashes), Act::Remove).unwrap();
    assert_eq!(collected, Collected::default());
    assert_eq!(fs::read(dir.join(DATABASE)).unwrap(), before);
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn a_pack_no_entry_names_is_removed() {
    // A pack a crash left behind, which no index entry names, holds
    // nothing to keep: collecting deletes it and counts its bytes.
    let dir = tmp("collect-orphan");
    let hash = {
        let mut store = Store::open(&dir).unwrap();
        store.put(&page(1)).unwrap()
    };
    let orphan = dir.join("packs/00000007.pack");
    fs::write(&orphan, [9u8; 100]).unwrap();
    let collector = Collector::lock(&dir).unwrap().unwrap();
    let collected = collector.collect(&live(&[hash]), Act::Remove).unwrap();
    assert_eq!(
        collected,
        Collected {
            pages: 0,
            bytes: 100
        }
    );
    assert!(!orphan.exists());
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn a_store_open_elsewhere_is_not_collected() {
    // While any store has the directory open, no collector gets it,
    // since that store may be about to read or name a page.
    let dir = tmp("collect-busy");
    let store = Store::open(&dir).unwrap();
    assert!(Collector::lock(&dir).unwrap().is_none());
    drop(store);
    assert!(Collector::lock(&dir).unwrap().is_some());
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn a_store_only_read_writes_nothing() {
    // Opening a store to read pages creates no pack.
    let dir = tmp("read-only");
    let store = Store::open(&dir).unwrap();
    assert_eq!(store.stats().pages, 0);
    assert_eq!(fs::read_dir(dir.join("packs")).unwrap().count(), 0);
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn inspection_and_gc_do_not_initialize_a_missing_store() {
    let dir = tmp("missing-store");
    fs::create_dir(&dir).unwrap();
    assert!(Store::inspect(&dir).is_err());
    assert!(Collector::lock(&dir).is_err());
    assert_eq!(fs::read_dir(&dir).unwrap().count(), 0);

    fs::create_dir(dir.join("packs")).unwrap();
    assert!(Store::inspect(&dir).is_err());
    let collector = Collector::lock(&dir).unwrap().unwrap();
    for act in [Act::DryRun, Act::Remove] {
        assert!(collector.collect(&PageSet::default(), act).is_err());
    }
    assert!(files(&dir).is_empty());
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn inspection_and_dry_run_leave_an_uncommitted_tail_for_recovery() {
    let dir = tmp("inspect-tail");
    let hash = Store::open(&dir).unwrap().put(&page(1)).unwrap();
    let pack = dir.join("packs/00000000.pack");
    let committed = files(&dir);
    OpenOptions::new()
        .append(true)
        .open(pack)
        .unwrap()
        .write_all(&[42])
        .unwrap();
    let before = files(&dir);
    assert!(Store::inspect(&dir).unwrap().cached(&hash));
    let collector = Collector::lock(&dir).unwrap().unwrap();
    let plan = collector.collect(&live(&[hash]), Act::DryRun).unwrap();
    assert_eq!(plan, Collected { pages: 0, bytes: 1 });
    drop(collector);
    assert_eq!(files(&dir), before);
    assert!(Store::open(&dir).unwrap().cached(&hash));
    assert_eq!(files(&dir), committed);
    fs::remove_dir_all(dir).unwrap();
}

fn on_disk(dir: &Path) -> u64 {
    on_disk_packs(&dir.join("packs"))
}

#[test]
fn workers_append_to_one_pack_without_republishing_cached_pages() {
    let root = tmp("append-tail");
    let dir = root.join(CHUNKS);
    let mut first = Store::open(&dir).unwrap();
    let mut second = Store::open(&dir).unwrap();
    let pages: Vec<_> = (1..=32).map(page).collect();
    first.put_all(&slices(&pages[..12])).unwrap();
    second.put_all(&slices(&pages[8..24])).unwrap();
    first.put_all(&slices(&pages[16..])).unwrap();
    second.refresh().unwrap();
    for p in &pages {
        assert!(second.cached(&Store::hash(p)));
    }
    assert_eq!(second.stats().pages, pages.len());
    assert_eq!(second.stats().stored_bytes, on_disk_packs(&dir));
    assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn concurrent_workers_deduplicate_and_refresh_across_pack_rollover() {
    let root = tmp("concurrent");
    let dir = root.join(CHUNKS);
    let first = Store::open(&dir).unwrap();
    let barrier = std::sync::Barrier::new(5);
    let pages: Vec<_> = (1..=40).map(noise).collect();
    std::thread::scope(|scope| {
        for id in 1..=5 {
            let (dir, barrier, pages) = (&dir, &barrier, &pages);
            scope.spawn(move || {
                let mut worker = Store::open(dir).unwrap();
                barrier.wait();
                worker.put_all(&slices(pages)).unwrap();
                worker.put(&page(id)).unwrap();
            });
        }
    });
    let mut buf = vec![0; PAGE];
    for p in &pages {
        first.get(&Store::hash(p), &mut buf).unwrap();
        assert_eq!(buf, *p);
    }
    assert_eq!(first.stats().pages, 45);
    assert_eq!(first.stats().stored_bytes, on_disk_packs(&dir));
    assert_eq!(fs::read_dir(&root).unwrap().count(), 2);
    assert!(root.join(DATABASE).is_file());
    assert!(
        fs::read_dir(&dir)
            .unwrap()
            .all(|e| e.unwrap().path().extension().unwrap() == "pack")
    );
    assert!(fs::read_dir(&dir).unwrap().count() > 2);
    fs::remove_dir_all(root).unwrap();
}

fn on_disk_packs(dir: &Path) -> u64 {
    fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().metadata().unwrap().len())
        .sum()
}

#[test]
fn sqlite_abort_after_pack_sync_preserves_committed_data_and_allows_retry() {
    use diesel::connection::SimpleConnection;
    let dir = tmp("abort");
    let mut store = Store::open(&dir).unwrap();
    let original = store.put(&page(7)).unwrap();
    let size = on_disk(&dir);
    let mut conn = catalog::connect(&dir.join(DATABASE), "rw").unwrap();
    conn.batch_execute("CREATE TRIGGER reject_insert BEFORE INSERT ON chunks BEGIN SELECT RAISE(ABORT,'injected'); END").unwrap();
    let rejected = page(17);
    assert!(store.put(&rejected).is_err());
    assert!(!store.contains(&Store::hash(&rejected)));
    assert_eq!(store.stats().pages, 1);
    let mut out = vec![0; PAGE];
    store.get(&original, &mut out).unwrap();
    assert_eq!(out, page(7));
    assert!(on_disk(&dir) > size);
    conn.batch_execute("DROP TRIGGER reject_insert").unwrap();
    drop(conn);
    let reopened = Store::open(&dir).unwrap();
    assert_eq!(on_disk(&dir), size);
    let hash = store.put(&rejected).unwrap();
    reopened.get(&hash, &mut out).unwrap();
    assert_eq!(out, rejected);
    assert_eq!(reopened.stats().pages, 2);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn truncated_committed_pack_stops_open_and_collection() {
    let dir = tmp("truncated");
    let mut store = Store::open(&dir).unwrap();
    let hash = store.put(&page(1)).unwrap();
    drop(store);
    let file = dir.join("packs/00000000.pack");
    let original = fs::read(&file).unwrap();
    fs::write(&file, &original[..original.len() - 1]).unwrap();
    assert!(Store::inspect(&dir).is_err());
    assert!(Store::open(&dir).is_err());
    for act in [Act::DryRun, Act::Remove] {
        assert!(
            Collector::lock(&dir)
                .unwrap()
                .unwrap()
                .collect(&live(&[hash]), act)
                .is_err()
        );
    }
    fs::write(&file, original).unwrap();
    let mut out = vec![0; PAGE];
    Store::open(&dir).unwrap().get(&hash, &mut out).unwrap();
    assert_eq!(out, page(1));
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn failed_compaction_preserves_original_locations() {
    let dir = tmp("failed-collection");
    let mut store = Store::open(&dir).unwrap();
    let hashes = put_pages(&mut store, 1, 3);
    drop(store);
    let collector = Collector::lock(&dir).unwrap().unwrap();
    CUT_SHORT.set(true);
    assert!(collector.collect(&live(&hashes[..1]), Act::Remove).is_err());
    drop(collector);
    let store = Store::open(&dir).unwrap();
    let mut out = vec![0; PAGE];
    for (i, hash) in hashes.iter().enumerate() {
        store.get(hash, &mut out).unwrap();
        assert_eq!(out, page(1 + i as u8));
    }
    drop(store);
    let collector = Collector::lock(&dir).unwrap().unwrap();
    assert_eq!(
        collector
            .collect(&live(&hashes[..1]), Act::Remove)
            .unwrap()
            .pages,
        2
    );
    drop(collector);
    assert_eq!(Store::open(&dir).unwrap().stats().pages, 1);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn a_page_that_reads_back_wrong_is_refused() {
    let dir = tmp("damaged-page");
    let mut store = Store::open(&dir).unwrap();
    let hashes = put_pages(&mut store, 1, 2);
    let first = store.location(&hashes[0]).unwrap().unwrap();
    let second = store.location(&hashes[1]).unwrap().unwrap();
    assert_eq!(first.len, second.len);
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(store.layout.pack(first.pack))
        .unwrap();
    let mut bytes = vec![0; first.len as usize];
    file.read_exact_at(&mut bytes, second.offset).unwrap();
    file.write_all_at(&bytes, first.offset).unwrap();
    let mut out = vec![0; PAGE];
    assert!(
        store
            .get(&hashes[0], &mut out)
            .unwrap_err()
            .to_string()
            .contains("damaged")
    );
    store.get(&hashes[1], &mut out).unwrap();
    assert_eq!(out, page(2));
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn a_clean_wal_store_opens_while_another_worker_holds_the_writer_lock() -> Result<()> {
    use diesel::connection::SimpleConnection;
    let dir = tmp("wal-read");
    let hash = Store::open(&dir)?.put(&page(1))?;
    let mut writer = catalog::connect(&dir.join(DATABASE), "rw")?;
    writer.batch_execute("PRAGMA journal_mode=WAL; BEGIN IMMEDIATE")?;
    let (tx, rx) = std::sync::mpsc::channel();
    let result = std::thread::scope(|scope| {
        let path = &dir;
        scope.spawn(move || tx.send(Store::open(path)).unwrap());
        let opened = rx.recv_timeout(std::time::Duration::from_secs(3));
        writer.batch_execute("ROLLBACK").unwrap();
        opened
    });
    assert!(result??.cached(&hash));
    fs::remove_dir_all(dir)?;
    Ok(())
}

#[test]
fn mixed_frame_sizes_survive_reopen_and_compaction() -> Result<()> {
    let dir = tmp("mixed-frames");
    let pages = [page(1), page(2), vec![3; 8192], vec![4; 8192], page(5)];
    let hashes = Store::open(&dir)?.put_all(&slices(&pages))?;
    for first in [0, 1] {
        if first == 1 {
            let gc = Collector::lock(&dir)?.unwrap();
            assert_eq!(gc.collect(&live(&hashes[first..]), Act::Remove)?.pages, 1);
        }
        let store = Store::inspect(&dir)?;
        for (hash, page) in hashes.iter().zip(&pages).skip(first) {
            let mut out = vec![0; page.len()];
            store.get(hash, &mut out)?;
            assert_eq!(out, *page);
        }
    }
    fs::remove_dir_all(dir)?;
    Ok(())
}

#[test]
fn duplicate_hashes_reject_the_entire_refresh_even_with_valid_checksums() -> Result<()> {
    use diesel::connection::SimpleConnection;
    let dir = tmp("duplicate-batch");
    let mut writer = Store::open(&dir)?;
    let first = writer.put(&page(1))?;
    let reader = Store::open(&dir)?;
    let tail = writer.put_all(&[&page(2), &page(3)])?;
    let second = writer.location(&tail[0])?.unwrap();
    let third = writer.location(&tail[1])?.unwrap();
    drop(writer);
    let mut conn = catalog::connect(&dir.join(DATABASE), "rw")?;
    for duplicate in [first, tail[0]] {
        conn.batch_execute("DELETE FROM chunks WHERE offset > 0")?;
        catalog::record_chunks(&mut conn, &[(tail[0], second), (duplicate, third)])?;
        assert!(
            reader
                .refresh()
                .unwrap_err()
                .to_string()
                .contains("duplicate")
        );
        assert!(!reader.cached(&tail[0]));
        reader.get(&first, &mut [0; PAGE])?;
        assert!(Store::inspect(&dir).is_err());
        assert!(Store::open(&dir).is_err());
    }
    drop(reader);
    let gc = Collector::lock(&dir)?.unwrap();
    assert!(gc.collect(&PageSet::default(), Act::Remove).is_err());
    fs::remove_dir_all(dir)?;
    Ok(())
}

#[test]
fn damaged_catalog_blocks_inspection_recovery_and_gc() {
    use diesel::connection::SimpleConnection;
    for (name, damage) in [
        ("gap", "DELETE FROM chunks WHERE offset = 0"),
        (
            "bad-hash",
            "UPDATE chunks SET entries = CAST(zeroblob(1) || substr(entries, 2) AS BLOB)",
        ),
        ("bad-size", "UPDATE chunks SET uncompressed_size = 1"),
        (
            "short-batch",
            "PRAGMA ignore_check_constraints=ON; UPDATE chunks SET entries = substr(entries, 1, 35)",
        ),
        (
            "long-batch",
            "PRAGMA ignore_check_constraints=ON; UPDATE chunks SET entries = CAST(entries || zeroblob(1) AS BLOB)",
        ),
        (
            "future",
            "INSERT INTO __diesel_schema_migrations(version) VALUES ('9999')",
        ),
        (
            "missing-migration",
            "DELETE FROM __diesel_schema_migrations",
        ),
        (
            "size",
            "UPDATE packs SET committed_size = committed_size - 1",
        ),
    ] {
        let dir = tmp(name);
        let mut store = Store::open(&dir).unwrap();
        put_pages(&mut store, 1, 3);
        drop(store);
        catalog::connect(&dir.join(DATABASE), "rw")
            .unwrap()
            .batch_execute(damage)
            .unwrap();
        let before = files(&dir);
        assert!(Store::inspect(&dir).is_err(), "inspection accepted {name}");
        assert!(Store::open(&dir).is_err(), "recovery accepted {name}");
        let collector = Collector::lock(&dir).unwrap().unwrap();
        for act in [Act::DryRun, Act::Remove] {
            assert!(
                collector.collect(&PageSet::default(), act).is_err(),
                "{act:?} accepted {name}"
            );
        }
        assert_eq!(before, files(&dir));
        fs::remove_dir_all(dir).unwrap();
    }
}

#[test]
fn get_many_and_contains_all_match_get_across_packs_duplicates_and_corruption() -> Result<()> {
    let dir = tmp("get-many");
    let mut store = Store::open(&dir)?;
    let pages: Vec<Vec<u8>> = (1..=40u8).map(page).collect();
    let hashes = store.put_all(&slices(&pages))?;
    drop(store);

    let store = Store::open(&dir)?;
    let mut check_hashes = vec![ZERO_PAGE];
    check_hashes.extend_from_slice(&hashes);
    assert!(store.contains_all(&check_hashes)?);
    let missing = Store::hash(&page(255));
    assert!(!store.contains_all([&hashes[0], &missing])?);

    // Batch read with ZERO_PAGE, duplicates, and reverse order across packs.
    let mut out_zero = vec![0xAAu8; PAGE];
    let mut out_first_a = vec![0u8; PAGE];
    let mut out_first_b = vec![0u8; PAGE];
    let mut out_last = vec![0u8; PAGE];
    let mut out_mid = vec![0u8; PAGE];
    {
        let mut reqs: Vec<(&Hash, &mut [u8])> = vec![
            (&hashes[39], &mut out_last),
            (&ZERO_PAGE, &mut out_zero),
            (&hashes[0], &mut out_first_a),
            (&hashes[17], &mut out_mid),
            (&hashes[0], &mut out_first_b),
        ];
        store.get_many(&mut reqs)?;
    }
    assert_eq!(out_zero, vec![0u8; PAGE]);
    assert_eq!(out_first_a, pages[0]);
    assert_eq!(out_first_b, pages[0]);
    assert_eq!(out_mid, pages[17]);
    assert_eq!(out_last, pages[39]);

    // Missing hash fails closed.
    let mut out_missing = vec![0u8; PAGE];
    assert!(store.get_many(&mut [(&missing, &mut out_missing)]).is_err());

    // 1-byte pack corruption fails closed in `get_many` just like `get`.
    let loc = store.location(&hashes[5])?.unwrap();
    let pack_path = store.layout.pack(loc.pack);
    let mut pack_bytes = fs::read(&pack_path)?;
    pack_bytes[loc.offset as usize + (loc.len as usize / 2)] ^= 0xff;
    fs::write(&pack_path, &pack_bytes)?;
    let mut out_corrupt = vec![0u8; PAGE];
    let err = store
        .get_many(&mut [(&hashes[0], &mut out_first_a), (&hashes[5], &mut out_corrupt)])
        .unwrap_err();
    assert!(err.to_string().contains("damaged"), "{err:#}");

    fs::remove_dir_all(dir)?;
    Ok(())
}
