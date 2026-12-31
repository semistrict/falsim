use super::*;
use crate::oci::tests::build_gzip_tar;

pub(in crate::oci) fn apply_files(
    stage: &Path,
    paths: &[&Path],
    diff_ids: Option<&[String]>,
) -> Result<()> {
    let home = Home::at(stage.join("catalog"))?;
    let _lease = cache::begin(&home)?;
    let mut blobs = paths
        .iter()
        .map(|p| cache::Blob::docker_layer(&home, File::open(p)?))
        .collect::<Result<Vec<_>>>()?;
    let tmp = super::super::TempStageDir::new(stage, "apply")?;
    let mut inputs = Inputs {
        layers: &mut blobs,
        fetch: &mut |_| unreachable!(),
        stage: &tmp.path,
        diff_ids,
    };
    let mut tree = Tree::default();
    for i in 0..paths.len() {
        let delta = tree.apply(index(inputs.open(i)?, i)?, i)?;
        pack(
            &tree,
            delta,
            &mut inputs,
            File::create(stage.join(format!("{i}.tar")))?,
        )?;
    }
    for (path, entry) in &tree.0 {
        if let Kind::File(data) = entry.kind {
            let destination = stage.join(path);
            fs::create_dir_all(destination.parent().unwrap())?;
            io::copy(&mut inputs.data(data)?, &mut File::create(destination)?)?;
        }
    }
    Ok(())
}

#[test]
fn erofs_overlay_limits_and_cached_reuse() {
    assert!(check_count(MAX_ROOT_IMAGES).is_ok());
    assert!(check_count(MAX_ROOT_IMAGES + 1).is_err());
    let stage = super::super::TempStageDir::new(&std::env::temp_dir(), "oci-reuse").unwrap();
    let home = Home::at(stage.path.join("home")).unwrap();
    let _lease = cache::begin(&home).unwrap();
    let base = build_gzip_tar(&[("base", b"original"), ("d/stale", b"old")]);
    let build = |data: &[u8]| {
        let tmp = super::super::TempStageDir::new(&stage.path, "build")?;
        let mut layers = Vec::new();
        for bytes in [
            &base,
            &build_gzip_tar(&[(".wh..wh..opq", b""), ("d/new", b"visible")]),
            &build_gzip_tar(&[("app", data), (".wh.base", b""), ("old/.wh..wh..opq", b"")]),
        ] {
            let path = tmp.path.join("input");
            fs::write(&path, bytes)?;
            layers.push(cache::Blob::docker_layer(&home, File::open(path)?)?);
        }
        let mut ids = Vec::new();
        for blob in &layers {
            let mut reader = Sha256Reader::new(layer_reader(blob.input())?);
            io::copy(&mut reader, &mut io::sink())?;
            ids.push(reader.digest());
        }
        if data == b"invalid" {
            ids[2] = super::super::sha256_digest(b"wrong");
        }
        let config =
            serde_json::to_vec(&serde_json::json!({"rootfs":{"type":"layers","diff_ids":ids}}))?;
        let manifest = cache::docker_manifest(&config, &layers)?;
        let digest = super::super::sha256_digest(&manifest);
        materialize(
            &home,
            cache::Source {
                arch: "amd64",
                digest: &digest,
                manifest: &manifest,
                config: &config,
                layers,
                origin: cache::Origin::Local,
            },
            Some(&ids),
            &tmp.path,
        )
    };
    let files = || {
        fs::read_dir(home.oci_cache().join("blobs/sha256"))
            .unwrap()
            .count()
    };
    assert!(build(b"invalid").is_err());
    assert_eq!(files(), 0);
    let first = build(b"one").unwrap();
    let before = files();
    assert!(build(b"invalid").is_err());
    assert_eq!(files(), before);
    let db_path = home.oci_cache().join("falsim.sqlite");
    let mut db = falsim_store::connect_sqlite(&db_path, "rw").unwrap();
    use diesel::connection::SimpleConnection;
    db.batch_execute("CREATE TRIGGER no_rewrites BEFORE UPDATE ON erofs_parts BEGIN SELECT RAISE(ABORT, 'rewrote a shared layer'); END;").unwrap();
    use std::os::unix::fs::MetadataExt;
    let inode = first.layers[0].path.metadata().unwrap().ino();
    let second = build(b"two").unwrap();
    assert_eq!(second.layers[0].path.metadata().unwrap().ino(), inode);
    assert_ne!(first.image_path, second.image_path);
    assert_eq!(first.layers.len(), 2);
    assert_eq!(first.layers, second.layers);
    assert_eq!(
        cache::lookup(&home, "amd64", &second.digest)
            .unwrap()
            .unwrap(),
        second
    );
    let lower = &first.layers[0].path;
    let bytes = fs::read(lower).unwrap();
    fs::write(lower, b"bad").unwrap();
    assert!(cache::lookup(&home, "amd64", &first.digest).is_err());
    assert!(build(b"three").is_err());
    fs::write(lower, bytes).unwrap();
    assert_eq!(
        cache::lookup(&home, "amd64", &first.digest)
            .unwrap()
            .unwrap(),
        first
    );
    // A catalog from the old release only has the raw layers and one
    // filesystem per image. Upgrade it offline and leave the old file alone.
    db.batch_execute("UPDATE filesystems SET lower_layers = json_array(json_extract(lower_layers,'$[1]'),json_extract(lower_layers,'$[0]'))")
        .unwrap();
    assert!(cache::lookup(&home, "amd64", &first.digest).is_err());
    db.batch_execute("UPDATE filesystems SET lower_layers = '[]'")
        .unwrap();
    assert!(cache::lookup(&home, "amd64", &first.digest).is_err());
    db.batch_execute("UPDATE filesystems SET lower_layers = NULL, stack_hash = NULL")
        .unwrap();
    db.batch_execute("DELETE FROM erofs_parts").unwrap();
    let legacy = fs::read(&first.image_path).unwrap();
    assert_eq!(
        cache::lookup(&home, "amd64", &first.digest)
            .unwrap()
            .unwrap(),
        first
    );
    assert_eq!(fs::read(&first.image_path).unwrap(), legacy);
    let upgraded = lower.metadata().unwrap().ino();
    assert_eq!(
        build(b"four").unwrap().layers[0]
            .path
            .metadata()
            .unwrap()
            .ino(),
        upgraded
    );
}

#[test]
fn erofs_registry_hit_skips_an_evicted_base_tar() {
    let stage = super::super::TempStageDir::new(&std::env::temp_dir(), "oci-fetch").unwrap();
    let home = Home::at(stage.path.join("home")).unwrap();
    let _lease = cache::begin(&home).unwrap();
    let base = build_gzip_tar(&[("base", b"keep")]);
    let build = |data: &[u8], expected: &[usize]| {
        let tmp = super::super::TempStageDir::new(&stage.path, "fetch").unwrap();
        let sources = [&base, &build_gzip_tar(&[("app", data)])];
        let manifest = serde_json::to_vec(&serde_json::json!({"layers": sources.iter()
            .map(|b| serde_json::json!({"digest":super::super::sha256_digest(b),"size": b.len()}))
            .collect::<Vec<_>>() }))
        .unwrap();
        let descs: Vec<super::super::OciDescriptor> = serde_json::from_value(
            serde_json::from_slice::<serde_json::Value>(&manifest).unwrap()["layers"].clone(),
        )
        .unwrap();
        let layers = descs
            .iter()
            .map(|d| cache::Blob::registry(&home, d).unwrap())
            .collect();
        let mut requests = Vec::new();
        let image = materialize_with_fetch(
            &home,
            cache::Source {
                arch: "amd64",
                digest: &super::super::sha256_digest(&manifest),
                manifest: &manifest,
                config: b"{}",
                layers,
                origin: cache::Origin::Registry("app:latest"),
            },
            None,
            &tmp.path,
            |i| {
                requests.push(i);
                cache::Blob::layer(&home, &descs[i], || Ok(sources[i].as_slice()))
            },
        )
        .unwrap();
        assert_eq!(requests, expected);
        image
    };
    let first = build(b"one", &[0, 1]);
    let raw = home
        .oci_cache()
        .join("blobs/sha256")
        .join(&super::super::sha256_digest(&base)[7..]);
    fs::remove_file(&raw).unwrap();
    let next = build(b"two", &[1]);
    assert_eq!(first.layers, next.layers);
    assert!(!raw.exists());
}

#[test]
fn opaque_replacement_does_not_clear_a_symlink_target() {
    let mut tree = Tree::default();
    let dir = Entry {
        uid: 0,
        gid: 0,
        mode: 0o755,
        kind: Kind::Directory,
    };
    tree.apply(
        vec![
            ("real/keep".into(), dir.clone()),
            (
                "alias".into(),
                Entry {
                    kind: Kind::Symlink("real".into()),
                    ..dir.clone()
                },
            ),
        ],
        0,
    )
    .unwrap();
    let delta = tree
        .apply(
            vec![
                ("alias/.wh..wh..opq".into(), dir.clone()),
                ("alias".into(), dir.clone()),
                ("alias/new".into(), dir),
            ],
            1,
        )
        .unwrap();
    assert!(tree.0.contains_key(Path::new("real/keep")));
    assert!(tree.0.contains_key(Path::new("alias/new")));
    assert_eq!(delta.opaque, BTreeSet::from([PathBuf::from("alias")]));
}

#[test]
fn cached_index_rejects_damage_and_trailing_bytes() {
    let entries = vec![(
        OsString::from("app"),
        Entry {
            uid: 1,
            gid: 2,
            mode: 0o755,
            kind: Kind::Directory,
        },
    )];
    let mut bytes = encode_index(&entries).unwrap();
    assert_eq!(decode_index(&bytes).unwrap().len(), 1);
    assert!(decode_index(&bytes[..bytes.len() - 1]).is_err());
    bytes.push(1);
    assert!(decode_index(&bytes).is_err());
    bytes.pop();
    let last = bytes.len() - 1;
    bytes[last] ^= 1;
    assert!(decode_index(&bytes).is_err());
}

#[test]
fn opaque_and_recreated_directories_keep_new_children() {
    let dir = Entry {
        uid: 2,
        gid: 3,
        mode: 0o700,
        kind: Kind::Directory,
    };
    let mut tree = Tree::default();
    let entries = |names: &[&str]| {
        names
            .iter()
            .map(|name| (OsString::from(name), dir.clone()))
            .collect()
    };
    tree.apply(entries(&["d", "d/old", "e/stale", "d-other"]), 0)
        .unwrap();
    let delta = tree
        .apply(entries(&["d/new", "d/.wh..wh..opq", ".wh.e", "e/fresh"]), 1)
        .unwrap();
    for path in ["d/old", "e/stale"] {
        assert!(!tree.0.contains_key(Path::new(path)));
    }
    for path in ["d/new", "e/fresh", "d-other"] {
        assert!(tree.0.contains_key(Path::new(path)));
    }
    assert_eq!(tree.0[Path::new("d")].mode, 0o700);
    assert!(delta.deleted.is_empty());
    assert_eq!(
        delta.opaque,
        BTreeSet::from([PathBuf::from("d"), PathBuf::from("e")])
    );
}
