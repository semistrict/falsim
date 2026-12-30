//! Isolate the cost of recording and reloading page locations.
//!
//! ```text
//! cargo test --locked --release -p falsim-store --lib catalog_layouts -- --ignored --nocapture
//! ```
//!
//! Set PAGES, WRITERS and ROUNDS with the FALSIM_BENCH_ prefix. TMPDIR selects
//! the filesystem. Each trial uses a fresh WAL database with synchronous=FULL.
//! The input models 4 KiB pages compressed to 1–3 KiB. No guest, compression
//! or payload I/O. Vary the number of entries per row using the production
//! encoder, integrity checks, publication transaction and incremental scan.
//! The single-entry control includes the same checksum as larger batches.
//! All trials rebuild the same in-memory index with the filesystem cache warm.
//! Use a disk-backed TMPDIR for durable I/O timings. The default may be tmpfs.

use super::*;
use anyhow::ensure;
use std::time::Instant;

const SCHEMA: &str = include_str!("../../migrations/0002_chunk_index/up.sql");
const PAGE: usize = 4096;
// Keep the production publication size even though unit tests use tiny batches.
const COMMIT: usize = 8192;

const BATCH_SIZES: [usize; 3] = [1, 256, BATCH_SIZE];

struct Catalog {
    batch_size: usize,
    db: PathBuf,
}

impl Catalog {
    fn create(dir: &Path, batch_size: usize) -> Result<Self> {
        let db = dir.join(DATABASE);
        let mut conn = connect(&db, "rwc")?;
        conn.batch_execute("PRAGMA journal_mode=WAL")?;
        conn.batch_execute(SCHEMA)?;
        Ok(Self { batch_size, db })
    }

    fn publish(
        &self,
        conn: &mut SqliteConnection,
        index: &mut Index,
        hashes: &[Hash],
    ) -> Result<()> {
        let entries = conn.immediate_transaction::<_, anyhow::Error, _>(|conn| {
            index.refresh(conn)?;
            let mut offset = index.cursor.map_or(0, |(_, end)| end);
            let mut entries = Vec::with_capacity(hashes.len());
            // Input batches contain distinct hashes. Writers overlap at page zero.
            for &hash in hashes {
                if index.pages.contains_key(&hash) {
                    continue;
                }
                let len = frame_len(&hash);
                entries.push((
                    hash,
                    Location {
                        pack: 0,
                        offset,
                        len,
                        raw: PAGE,
                    },
                ));
                offset += u64::from(len);
            }
            if entries.is_empty() {
                return Ok(entries);
            }
            record_pack(conn, 0, offset, false)?;
            for batch in entries.chunks(self.batch_size) {
                record_chunks(conn, batch)?;
            }
            Ok(entries)
        })?;
        index.extend(entries);
        Ok(())
    }
}

fn frame_len(hash: &Hash) -> u32 {
    1024 + u32::from(u16::from_le_bytes([hash[0], hash[1]]) % 2048)
}

// Process write traffic includes the journal and checkpoints. It measures
// bytes handed to the kernel, independent of the filesystem's block size.
fn written() -> Option<u64> {
    fs::read_to_string("/proc/self/io")
        .ok()?
        .lines()
        .find_map(|s| s.strip_prefix("wchar: ")?.parse().ok())
}

#[derive(Debug)]
struct Sample {
    write_ms: f64,
    load_ms: f64,
    written: Option<u64>,
    retained: u64,
}

fn trial(catalog: &Catalog, hashes: &[Hash], writers: usize) -> Result<Sample> {
    let before = written();
    let start = Instant::now();
    std::thread::scope(|scope| -> Result<()> {
        let mut threads = Vec::new();
        let mut remaining = hashes;
        for left in (1..=writers).rev() {
            let (part, rest) = remaining.split_at(remaining.len().div_ceil(left));
            remaining = rest;
            threads.push(scope.spawn(move || -> Result<()> {
                let mut conn = connect(&catalog.db, "rw")?;
                let mut index = Index::default();
                for batch in part.chunks(COMMIT) {
                    catalog.publish(&mut conn, &mut index, batch)?;
                }
                catalog.publish(&mut conn, &mut index, &hashes[..1])
            }));
        }
        for thread in threads {
            thread.join().expect("catalog writer panicked")?;
        }
        Ok(())
    })?;
    let write_ms = start.elapsed().as_secs_f64() * 1000.0;
    let written = before.zip(written()).map(|(a, b)| b - a);
    let retained = fs::metadata(&catalog.db)?.len();
    ensure!(
        !catalog.db.with_extension("sqlite-wal").try_exists()?,
        "WAL still open"
    );
    let start = Instant::now();
    let mut index = Index::default();
    index.refresh_from(&catalog.db)?;
    let load_ms = start.elapsed().as_secs_f64() * 1000.0;
    // Check coverage and uniqueness outside the timed scan, including the
    // hash submitted by all writers. Pack order depends on the writer schedule.
    ensure!(index.pages.len() == hashes.len(), "wrong page count");
    let mut locations = Vec::with_capacity(hashes.len());
    for hash in hashes {
        let loc = index.pages.get(hash).context("missing page")?;
        ensure!(
            loc.pack == 0 && loc.raw == PAGE && loc.len == frame_len(hash),
            "wrong location"
        );
        locations.push(loc);
    }
    locations.sort_unstable_by_key(|loc| loc.offset);
    let mut end = 0;
    for loc in locations {
        ensure!(loc.offset == end, "duplicate or missing frame");
        end += u64::from(loc.len);
    }
    ensure!(
        last_pack(&mut connect(&catalog.db, "ro")?)? == Some((0, end, false)),
        "wrong committed size"
    );
    Ok(Sample {
        write_ms,
        load_ms,
        written,
        retained,
    })
}

fn run(batch_size: usize, hashes: &[Hash], writers: usize) -> Result<Sample> {
    static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let id = NEXT.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("falsim-catalog-{}-{id}", std::process::id()));
    fs::create_dir(&dir)?;
    let result = Catalog::create(&dir, batch_size).and_then(|c| trial(&c, hashes, writers));
    fs::remove_dir_all(dir)?;
    result
}

fn setting(name: &str, default: usize) -> Result<usize> {
    let key = format!("FALSIM_BENCH_{name}");
    let n = match std::env::var(&key) {
        Ok(value) => value.parse()?,
        Err(std::env::VarError::NotPresent) => default,
        Err(e) => return Err(e.into()),
    };
    ensure!(n > 0, "{key} must be positive");
    Ok(n)
}

fn inputs(n: usize) -> Vec<Hash> {
    (0..n)
        .map(|i| *blake3::hash(&(i as u64).to_le_bytes()).as_bytes())
        .collect()
}

fn report(round: &str, batch_size: usize, samples: &[Sample]) {
    let median = |field: fn(&Sample) -> f64| {
        let mut values: Vec<_> = samples.iter().map(field).collect();
        values.sort_unstable_by(f64::total_cmp);
        let mid = values.len() / 2;
        (values[mid] + values[(values.len() - 1) / 2]) / 2.0
    };
    let written = if samples.iter().all(|s| s.written.is_some()) {
        format!(
            "{:.2}",
            median(|s| s.written.unwrap_or_default() as f64) / 1048576.0
        )
    } else {
        "-".to_string()
    };
    println!(
        "{round} {batch_size:?} {:.2} {:.2} {written} {:.2}",
        median(|s| s.write_ms),
        median(|s| s.load_ms),
        median(|s| s.retained as f64) / 1048576.0
    );
}

#[test]
#[ignore = "storage microbenchmark, run in release mode"]
fn catalog_layouts() -> Result<()> {
    let pages = setting("PAGES", 262144)?;
    let writers = setting("WRITERS", 3)?;
    let rounds = setting("ROUNDS", 3)?;
    ensure!(writers <= pages, "more writers than pages");
    let hashes = inputs(pages);
    println!("pages={pages} writers={writers} rounds={rounds} commit={COMMIT}");
    println!("round batch_size write_ms load_ms written_MiB retained_MiB");
    let mut trials = BATCH_SIZES.map(|batch_size| (batch_size, Vec::new()));
    for round in 1..=rounds {
        for (batch_size, samples) in &mut trials {
            let sample = run(*batch_size, &hashes, writers)?;
            report(
                &round.to_string(),
                *batch_size,
                std::slice::from_ref(&sample),
            );
            samples.push(sample);
        }
        trials.rotate_left(2);
    }
    for (batch_size, samples) in trials {
        report("median", batch_size, &samples);
    }
    Ok(())
}

#[test]
fn layouts_round_trip_partial_batches_and_shared_pages() -> Result<()> {
    let hashes = inputs(3091);
    for batch_size in BATCH_SIZES {
        run(batch_size, &hashes, 3)?;
    }
    Ok(())
}

#[test]
fn a_large_write_packs_1024_pages_per_row_and_keeps_a_partial_tail() -> Result<()> {
    let mut conn = SqliteConnection::establish(":memory:")?;
    conn.batch_execute(SCHEMA)?;
    let mut offset = 0;
    let entries: Vec<_> = inputs(COMMIT + 1)
        .into_iter()
        .map(|hash| {
            let len = frame_len(&hash);
            let loc = Location {
                pack: 0,
                offset,
                len,
                raw: PAGE,
            };
            offset += u64::from(len);
            (hash, loc)
        })
        .collect();
    record_pack(&mut conn, 0, offset, false)?;
    record_chunks(&mut conn, &entries)?;
    let rows = chunks::table
        .order(chunks::offset)
        .load::<Batch>(&mut conn)?;
    assert_eq!(rows.len(), 9);
    assert!(
        rows[..8]
            .iter()
            .all(|row| row.entries.len() == 1024 * ENTRY_SIZE)
    );
    assert_eq!(rows[8].entries.len(), ENTRY_SIZE);
    let mut index = Index::default();
    index.refresh(&mut conn)?;
    assert_eq!(index.pages, entries.into_iter().collect());
    Ok(())
}
