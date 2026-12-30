//! Samples of the file formats falsim writes and later builds must read:
//! a run's manifest, its trace and its keyframes, and the page store. Each
//! sample under tests/formats/ is named for the version of its format, and
//! its BLAKE3 hash is pinned below.
//!
//! The sample of each format's current version must read and write back
//! byte for byte, so changing what a format holds without changing its
//! version fails here. A sample never changes once its version is
//! released: a new format is a new version with a sample of its own, and
//! the old samples stay, for the code that reads old versions to be tested
//! against. `FALSIM_WRITE_SAMPLES=1` writes the samples of the current
//! versions that the tests make up (the keyframe). The v1 store is frozen. The
//! manifest and the trace are copied from a run recorded with the build.

use std::fs;
use std::path::{Path, PathBuf};

use falsim_core::keyframes::{self, KEYFRAME_VERSION};
use falsim_store::{Store, hex};
use falsim_trace::manifest::{MANIFEST_VERSION, Manifest, OLDEST_MANIFEST_VERSION};
use falsim_trace::{TRACE_VERSION, TraceWriter};
use falsim_vmm::snapshot::Keyframe;

/// Every sample file, by its path under tests/formats/, and the BLAKE3
/// hash of its contents.
const SAMPLES: &[(&str, &str)] = &[
    (
        "keyframe-1.kf",
        "ad368871bceabae1a14bc2bfdc2c5750284133a552f09afb66d4e33a1ef15cc9",
    ),
    (
        "keyframe-2.kf",
        "44546810bb33101184106ea4de9977abe2ed99e3a0f78d3179634708286c4726",
    ),
    (
        "keyframe-3.kf",
        "2409147035f75d9858142d12641d87ceed9a1a831c8761ef88e03c40eb8f578f",
    ),
    (
        "keyframe-4.kf",
        "fc91a704267fbb7a37ae1750f800fa59cf3eb2b161dbc77e80526adc41f99ce5",
    ),
    (
        "keyframe-5.kf",
        "187d1df26dd2bf450534a2ebc9294a9959a24c6bccb86f29d5c6a8e6038d9a7d",
    ),
    (
        "manifest-2.json",
        "78b067050386a89376eadf953f1e4af49c03be1130d25386cd6f4079ff68e02b",
    ),
    (
        "manifest-3.json",
        "216fbb3a78fd49d3ae5c048e6e9ea9908ebda53df9634667309a5cfde4b9f2ac",
    ),
    (
        "manifest-4.json",
        "5ac5c9097322c67d4d28241b04f155d49af4d51dd3cd96af9e6957e41faffc43",
    ),
    (
        "manifest-5.json",
        "30c3736b4806e6ac60863eb5518172b8a097898176048ec4e1d8ac41c6815238",
    ),
    (
        "manifest-6.json",
        "9c5d478860df59041d745d3aaecc141cc1769619afdb9ccaa02fe404bc115b3f",
    ),
    (
        "manifest-7.json",
        "64f8a355505cf0650c2771f52a70bb1e3c9492ff4775e95f8eb9718fdda4ff50",
    ),
    (
        "store-1/format",
        "50cc1102b1c612e6962547aacdcef9a400d4416ef8dd9388e885991853c400c9",
    ),
    (
        "store-1/index",
        "835336a3f0bea20251acec562fc21bdbd769fefa9694b30d7c3cdd706d4c772a",
    ),
    (
        "store-1/packs/00000000.pack",
        "c00a0ce8a2fbfe0187afdf64f2ae2b53ce2c897f53519903865ffa0d53870515",
    ),
    (
        "trace-1.bin",
        "bda4d9b18e9a59dc45da408129cfc239e1206acab0b3d4de3141fce76e6380e7",
    ),
    (
        "trace-2.bin",
        "d8367217680c5633310e3e4be09b5752797dd3bf4450c82dae816a9441b4fa9e",
    ),
];

/// The environment variable that has the tests write the samples they
/// make up.
const WRITE_SAMPLES: &str = "FALSIM_WRITE_SAMPLES";

/// The pages the store sample holds, each a page of one byte repeated.
const STORE_FILLS: [u8; 2] = [0x11, 0x22];
const PAGE: usize = 4096;

fn samples() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/formats")
}

fn manifest_sample(version: u32) -> PathBuf {
    samples().join(format!("manifest-{version}.json"))
}

fn trace_sample() -> PathBuf {
    samples().join(format!("trace-{TRACE_VERSION}.bin"))
}

fn keyframe_sample() -> PathBuf {
    samples().join(format!("keyframe-{KEYFRAME_VERSION}.kf"))
}

fn store_sample() -> PathBuf {
    samples().join("store-1")
}

/// The files of the store sample that are its format: the format file,
/// the index and the pack. Opening a store adds locks, which are not.
const STORE_FILES: [&str; 3] = ["format", "index", "packs/00000000.pack"];

/// The keyframe the keyframe sample holds: every field its default but the
/// step, the parent, a few pages, the monitor idle flag, and VirtIO v1 + v2
/// devices so v4 encodes the idle flag alongside the full 9-device VirtIO
/// extension trailer while v3 encodes 9-device VirtIO state, v2 encodes
/// 6-device v1 VirtIO state, and v1 encodes the standalone base format.
fn sample_keyframe() -> Keyframe {
    let mut kf = Keyframe::default();
    kf.step = 4096;
    kf.parent = Some(2048);
    kf.pages = vec![(0, [1; 32]), (7, [2; 32])];
    kf.set_monitor_idle(true);
    kf.set_virtio_state(falsim_vmm::virtio_mmio::VirtioDevicesSnapshot {
        fs: Some(falsim_vmm::virtio_fs::VirtioFs::new(0x1000_0000, 4 << 20)),
        blk: Some(falsim_vmm::virtio_blk::VirtioBlk::new(16 << 20).snapshot()),
        console: Some(falsim_vmm::virtio_console::VirtioConsole::new().snapshot()),
        rng: Some(falsim_vmm::virtio_rng::VirtioRng::new([7u8; 32]).snapshot()),
        root_blk: Some(
            falsim_vmm::virtio_blk::VirtioBlk::new_read_only(16 << 20, false).snapshot(),
        ),
        ..Default::default()
    });
    kf
}

fn page(fill: u8) -> Vec<u8> {
    vec![fill; PAGE]
}

/// The made-up samples, written when asked for, once however many tests
/// ask.
fn write_samples_if_asked() {
    static WRITTEN: std::sync::Once = std::sync::Once::new();
    if std::env::var_os(WRITE_SAMPLES).is_some() {
        WRITTEN.call_once(|| write_samples().expect("writing the samples"));
    }
}

fn write_samples() -> anyhow::Result<()> {
    fs::create_dir_all(samples())?;
    fs::write(keyframe_sample(), keyframes::encode(&sample_keyframe())?)?;
    Ok(())
}

/// Each sample is as it was checked in: its hash is the one pinned, and
/// every file under tests/formats/ has a pinned hash. A sample that
/// changed is a format changed without a new version.
#[test]
fn samples_are_as_they_were_checked_in() {
    write_samples_if_asked();
    let mut found = Vec::new();
    let mut dirs = vec![samples()];
    while let Some(dir) = dirs.pop() {
        for entry in fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                dirs.push(path);
                continue;
            }
            let name = path.strip_prefix(samples()).unwrap();
            found.push(name.to_str().unwrap().to_string());
        }
    }
    found.sort();
    let mut pinned: Vec<String> = SAMPLES.iter().map(|(name, _)| name.to_string()).collect();
    pinned.sort();

    let mut wrong = Vec::new();
    for name in &found {
        let got = hex(&Store::hash(&fs::read(samples().join(name)).unwrap()));
        match SAMPLES.iter().find(|(n, _)| n == name) {
            Some((_, want)) if *want == got => {}
            Some(_) => wrong.push(format!("{name} changed: now {got}")),
            None => wrong.push(format!("{name} is not pinned: (\"{name}\", \"{got}\"),")),
        }
    }
    for name in pinned.iter().filter(|n| !found.contains(n)) {
        wrong.push(format!("{name} is pinned but gone"));
    }
    assert!(
        wrong.is_empty(),
        "a released sample never changes; for a new format, bump its version and add a \
         sample of the new one:\n{}",
        wrong.join("\n")
    );
}

/// The manifest sample of each version this build reads reads, and writes
/// back as the same bytes, and carries a verdict the engine judged.
#[test]
fn the_manifest_samples_read_and_write_back() {
    for version in OLDEST_MANIFEST_VERSION..=MANIFEST_VERSION {
        let bytes = fs::read(manifest_sample(version)).expect("a manifest sample");
        let manifest = Manifest::parse(&bytes).unwrap();
        assert_eq!(serde_json::to_vec_pretty(&manifest).unwrap(), bytes);
        assert!(manifest.verdict.is_final());
    }
}

/// The trace sample's records read, and write back as the same bytes.
#[test]
fn the_trace_sample_reads_and_writes_back() {
    let path = trace_sample();
    let bytes = fs::read(&path).expect("a trace sample of the current version");
    let records = falsim_trace::records(&path).unwrap();
    assert!(!records.is_empty());
    falsim_trace::Trace::decode(&records).unwrap();
    let mut writer = TraceWriter::new(Vec::new());
    for (step, record) in &records {
        writer.record(*step, record).unwrap();
    }
    assert_eq!(writer.finish().unwrap(), bytes);
}

/// The keyframe sample reads as the keyframe it was made from, and writes
/// back as the same bytes.
#[test]
fn the_keyframe_sample_reads_and_writes_back() {
    write_samples_if_asked();
    let bytes = fs::read(keyframe_sample()).expect("a keyframe sample of the current version");
    let kf = keyframes::decode(&bytes).unwrap();
    let want = sample_keyframe();
    assert_eq!(
        (kf.step, kf.parent, &kf.pages),
        (want.step, want.parent, &want.pages)
    );
    assert_eq!(keyframes::encode(&kf).unwrap(), bytes);

    // Pre-VirtIO v1 keyframe sample decodes cleanly and re-encodes back as v1.
    let v1_bytes = fs::read(samples().join("keyframe-1.kf")).expect("v1 keyframe sample");
    let v1_kf = keyframes::decode(&v1_bytes).unwrap();
    assert_eq!(
        (v1_kf.step, v1_kf.parent, &v1_kf.pages),
        (want.step, want.parent, &want.pages)
    );
    assert_eq!(keyframes::encode(&v1_kf).unwrap(), v1_bytes);

    // 6-device VirtIO v2 keyframe sample decodes cleanly and re-encodes back as v2.
    let v2_bytes = fs::read(samples().join("keyframe-2.kf")).expect("v2 keyframe sample");
    let v2_kf = keyframes::decode(&v2_bytes).unwrap();
    assert_eq!(
        (v2_kf.step, v2_kf.parent, &v2_kf.pages),
        (want.step, want.parent, &want.pages)
    );
    assert!(v2_kf.virtio_state().fs.is_some());
    assert!(!v2_kf.virtio_state().has_v2_devices());
    assert!(!v2_kf.monitor_idle());
    assert_eq!(keyframes::encode(&v2_kf).unwrap(), v2_bytes);

    // 9-device VirtIO v3 keyframe sample decodes cleanly and re-encodes back as v3.
    let v3_bytes = fs::read(samples().join("keyframe-3.kf")).expect("v3 keyframe sample");
    let v3_kf = keyframes::decode(&v3_bytes).unwrap();
    assert_eq!(
        (v3_kf.step, v3_kf.parent, &v3_kf.pages),
        (want.step, want.parent, &want.pages)
    );
    assert!(v3_kf.virtio_state().has_v2_devices());
    assert!(!v3_kf.monitor_idle());
    assert_eq!(keyframes::encode(&v3_kf).unwrap(), v3_bytes);

    // 9-device VirtIO + idle v4 keyframe sample decodes cleanly and re-encodes back as v4.
    let v4_bytes = fs::read(samples().join("keyframe-4.kf")).expect("v4 keyframe sample");
    let v4_kf = keyframes::decode(&v4_bytes).unwrap();
    assert_eq!(
        (v4_kf.step, v4_kf.parent, &v4_kf.pages),
        (want.step, want.parent, &want.pages)
    );
    assert!(v4_kf.virtio_state().has_v2_devices());
    assert!(v4_kf.virtio_state().root_blk.is_none());
    assert!(v4_kf.monitor_idle());
    assert_eq!(keyframes::encode(&v4_kf).unwrap(), v4_bytes);
}

/// Never create a new empty store over the retired v1 index.
#[test]
fn the_legacy_store_sample_is_rejected_without_modification() {
    write_samples_if_asked();
    let copy = std::env::temp_dir().join(format!("falsim-store-sample-{}", std::process::id()));
    let _ = fs::remove_dir_all(&copy);
    for file in STORE_FILES {
        let to = copy.join(file);
        fs::create_dir_all(to.parent().unwrap()).unwrap();
        fs::copy(store_sample().join(file), &to).expect("v1 sample");
    }
    assert!(
        Store::open(&copy)
            .unwrap_err()
            .to_string()
            .contains("unsupported legacy")
    );
    assert!(!copy.join(falsim_store::DATABASE).exists());
    for file in STORE_FILES {
        assert_eq!(
            fs::read(copy.join(file)).unwrap(),
            fs::read(store_sample().join(file)).unwrap()
        );
    }
    fs::remove_dir_all(&copy).unwrap();
}

#[test]
fn sqlite_store_round_trips_pages_and_keeps_the_pack_encoding() {
    let dir = std::env::temp_dir().join(format!("falsim-store-roundtrip-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let mut store = Store::open(&dir).unwrap();
    for fill in STORE_FILLS {
        store.put(&page(fill)).unwrap();
    }
    drop(store);
    let store = Store::open(&dir).unwrap();
    assert_eq!(store.stats().pages, STORE_FILLS.len());
    assert_eq!(
        fs::read(dir.join("packs/00000000.pack")).unwrap(),
        fs::read(store_sample().join("packs/00000000.pack")).unwrap()
    );
    let mut out = vec![0; PAGE];
    for fill in STORE_FILLS {
        store.get(&Store::hash(&page(fill)), &mut out).unwrap();
        assert_eq!(out, page(fill));
    }
    fs::remove_dir_all(dir).unwrap();
}
