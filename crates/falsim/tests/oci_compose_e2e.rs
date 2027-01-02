//! End-to-end tests for OCI/Docker image resolution and Docker Compose support
//! over both the CLI and gRPC control plane.

mod common;

use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;

use common::{
    GrpcClient, TempDir, ensure_replay_ok, falsim_bin, find_c_compiler, fixtures_dir,
    require_kvm_and_guest, run_cmd, which,
};
use flate2::Compression;
use flate2::write::GzEncoder;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

fn oci_arch() -> &'static str {
    if cfg!(target_arch = "aarch64") {
        "arm64"
    } else {
        "amd64"
    }
}

fn sha256_hex(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    let bytes = h.finalize();
    let mut out = String::with_capacity(64);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn sha256_digest(data: &[u8]) -> String {
    format!("sha256:{}", sha256_hex(data))
}

fn gzip_bytes(raw: &[u8]) -> Vec<u8> {
    let mut enc = GzEncoder::new(Vec::new(), Compression::default());
    enc.write_all(raw).expect("gzip write");
    enc.finish().expect("gzip finish")
}

fn tar_add_bytes(
    tb: &mut tar::Builder<Vec<u8>>,
    name: &str,
    data: &[u8],
    mode: u32,
    uid: u64,
    gid: u64,
) {
    let mut hdr = tar::Header::new_gnu();
    hdr.set_size(data.len() as u64);
    hdr.set_mode(mode);
    hdr.set_uid(uid);
    hdr.set_gid(gid);
    hdr.set_mtime(1);
    hdr.set_entry_type(tar::EntryType::Regular);
    tb.append_data(&mut hdr, name, data).expect("append file");
}

fn tar_add_dir(tb: &mut tar::Builder<Vec<u8>>, name: &str, mode: u32, uid: u64, gid: u64) {
    let mut hdr = tar::Header::new_gnu();
    hdr.set_size(0);
    hdr.set_mode(mode);
    hdr.set_uid(uid);
    hdr.set_gid(gid);
    hdr.set_mtime(1);
    hdr.set_entry_type(tar::EntryType::Directory);
    tb.append_data(&mut hdr, name, &[][..]).expect("append dir");
}

fn tar_add_link(tb: &mut tar::Builder<Vec<u8>>, name: &str, target: &str, kind: tar::EntryType) {
    let mut hdr = tar::Header::new_gnu();
    hdr.set_size(0);
    hdr.set_mode(0o777);
    hdr.set_mtime(1);
    hdr.set_entry_type(kind);
    tb.append_link(&mut hdr, name, target).expect("append link");
}

fn build_oci_archive(guest_bin: &Path, out_tar: &Path) {
    let bin_bytes = fs::read(guest_bin).expect("read guest bin");

    // Layer 0: hidden by opaque whiteouts in layer 1.
    let mut l0 = tar::Builder::new(Vec::new());
    tar_add_bytes(&mut l0, "root-stale", b"hidden", 0o644, 0, 0);
    tar_add_bytes(&mut l0, "etc/old", b"hidden", 0o644, 0, 0);
    let l0_raw = l0.into_inner().expect("finish l0");
    let l0_gz = gzip_bytes(&l0_raw);
    let l0_digest = sha256_digest(&l0_gz);

    // Layer 1: base filesystem + binary + /etc/passwd + files to whiteout.
    let mut l1 = tar::Builder::new(Vec::new());
    tar_add_dir(&mut l1, "app", 0o755, 0, 0);
    tar_add_dir(&mut l1, "app/owned_by_1000", 0o700, 1000, 1000);
    tar_add_dir(&mut l1, "data", 0o777, 0, 0);
    tar_add_dir(&mut l1, "etc", 0o755, 0, 0);
    tar_add_dir(&mut l1, "usr/bin", 0o755, 0, 0);
    tar_add_dir(&mut l1, "var/old", 0o755, 0, 0);
    tar_add_bytes(&mut l1, "usr/bin/oci_guest_check", &bin_bytes, 0o755, 0, 0);
    tar_add_bytes(
        &mut l1,
        "etc/passwd",
        b"root:x:0:0::/root:/bin/sh\nappuser:x:1000:1000::/app:/bin/sh\n",
        0o644,
        0,
        0,
    );
    tar_add_bytes(
        &mut l1,
        "etc/group",
        b"root:x:0:\nappuser:x:1000:\n",
        0o644,
        0,
        0,
    );
    tar_add_bytes(&mut l1, "etc/keep.txt", b"keep\n", 0o644, 0, 0);
    tar_add_bytes(&mut l1, "etc/readonly.txt", b"ro\n", 0o444, 0, 0);
    tar_add_bytes(&mut l1, "etc/remove_me.txt", b"delete me\n", 0o644, 0, 0);
    tar_add_bytes(&mut l1, "var/old/stale.txt", b"stale\n", 0o644, 0, 0);
    tar_add_bytes(&mut l1, ".wh..wh..opq", b"", 0o644, 0, 0);
    tar_add_bytes(&mut l1, "real/keep", b"kept", 0o644, 0, 0);
    tar_add_link(&mut l1, "alias", "real", tar::EntryType::Symlink);
    let l1_raw = l1.into_inner().expect("finish l1");
    let l1_gz = gzip_bytes(&l1_raw);
    let l1_digest = sha256_digest(&l1_gz);

    // Layer 2: whiteout + opaque dir + hard link + fresh file.
    let mut l2 = tar::Builder::new(Vec::new());
    tar_add_bytes(&mut l2, "alias/.wh..wh..opq", b"", 0o644, 0, 0);
    tar_add_dir(&mut l2, "alias", 0o755, 0, 0);
    tar_add_bytes(&mut l2, "alias/new", b"added", 0o644, 0, 0);
    tar_add_bytes(&mut l2, "etc/.wh.remove_me.txt", b"", 0o644, 0, 0);
    tar_add_bytes(&mut l2, "etc/layer2.txt", b"layer2\n", 0o644, 0, 0);
    tar_add_link(
        &mut l2,
        "etc/keep-alias.txt",
        "etc/keep.txt",
        tar::EntryType::Link,
    );
    tar_add_bytes(&mut l2, "var/old/.wh..wh..opq", b"", 0o644, 0, 0);
    tar_add_bytes(&mut l2, "var/old/fresh.txt", b"fresh\n", 0o644, 0, 0);
    let l2_raw = l2.into_inner().expect("finish l2");
    let l2_gz = gzip_bytes(&l2_raw);
    let l2_digest = sha256_digest(&l2_gz);

    let config_bytes = serde_json::to_vec(&json!({
        "architecture": oci_arch(),
        "os": "linux",
        "config": {
            "Entrypoint": ["/usr/bin/oci_guest_check"],
            "Cmd": ["default-arg"],
            "Env": [
                "PATH=/usr/local/bin:/usr/bin:/bin",
                "FROM_IMG=yes",
                "OVERRIDE_ME=from_img",
            ],
            "WorkingDir": "/app",
            "User": "appuser",
        },
        "rootfs": {
            "type": "layers",
            "diff_ids": [sha256_digest(&l0_raw), sha256_digest(&l1_raw), sha256_digest(&l2_raw)],
        }
    }))
    .expect("config json");
    let config_digest = sha256_digest(&config_bytes);

    let manifest_bytes = serde_json::to_vec(&json!({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "config": {
            "mediaType": "application/vnd.oci.image.config.v1+json",
            "digest": config_digest,
            "size": config_bytes.len(),
        },
        "layers": [
            {"mediaType": "application/vnd.oci.image.layer.v1.tar+gzip", "digest": l0_digest, "size": l0_gz.len()},
            {"mediaType": "application/vnd.oci.image.layer.v1.tar+gzip", "digest": l1_digest, "size": l1_gz.len()},
            {"mediaType": "application/vnd.oci.image.layer.v1.tar+gzip", "digest": l2_digest, "size": l2_gz.len()},
        ]
    }))
    .expect("manifest json");
    let manifest_digest = sha256_digest(&manifest_bytes);

    let index_bytes = serde_json::to_vec(&json!({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.index.v1+json",
        "manifests": [{
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "digest": manifest_digest,
            "size": manifest_bytes.len(),
            "platform": {"os": "linux", "architecture": oci_arch()},
        }]
    }))
    .expect("index json");
    let oci_layout = br#"{"imageLayoutVersion":"1.0.0"}"#;

    let mut outer = tar::Builder::new(Vec::new());
    tar_add_bytes(&mut outer, "oci-layout", oci_layout, 0o644, 0, 0);
    tar_add_bytes(&mut outer, "index.json", &index_bytes, 0o644, 0, 0);
    for (digest, blob) in [
        (&manifest_digest, manifest_bytes.as_slice()),
        (&config_digest, config_bytes.as_slice()),
        (&l0_digest, l0_gz.as_slice()),
        (&l1_digest, l1_gz.as_slice()),
        (&l2_digest, l2_gz.as_slice()),
    ] {
        let hex = digest.strip_prefix("sha256:").expect("sha256 prefix");
        tar_add_bytes(
            &mut outer,
            &format!("blobs/sha256/{hex}"),
            blob,
            0o644,
            0,
            0,
        );
    }
    fs::write(out_tar, outer.into_inner().expect("finish outer")).expect("write archive");
}

fn write_mode_file(path: &Path, contents: &str, mode: u32) {
    fs::write(path, contents).expect("write file");
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).expect("chmod");
}

#[tokio::test]
async fn offline_oci_archive_compose_cli_and_grpc_e2e() {
    let Some(_guest) = require_kvm_and_guest() else {
        return;
    };
    if !cfg!(target_os = "linux") || which("mkfs.erofs").is_none() {
        eprintln!("skipped: requires Linux and mkfs.erofs");
        return;
    }
    let Some(cc) = find_c_compiler(false) else {
        eprintln!("skipped: requires C compiler");
        return;
    };

    let tmp = TempDir::new("oci-offline");
    let home = tmp.path().join("home");
    fs::create_dir_all(&home).expect("create home");
    let home_str = home.to_string_lossy().into_owned();
    let bin = falsim_bin();

    // 1. Build static Linux guest probe and pack 3-layer gzipped OCI archive.
    let guest_bin = tmp.path().join("oci_guest_check");
    run_cmd(
        Command::new(&cc)
            .args(["-static", "-O2"])
            .arg(fixtures_dir().join("oci_guest_check.c"))
            .arg("-o")
            .arg(&guest_bin),
    );
    let archive_path = tmp.path().join("test-app.tar");
    build_oci_archive(&guest_bin, &archive_path);

    // 2. Copy Compose fixture + bind-mounted files with distinct modes.
    write_mode_file(&tmp.path().join("app.conf"), "mode=sim\n", 0o644);
    write_mode_file(&tmp.path().join("run.sh"), "#!/bin/sh\n", 0o755);
    write_mode_file(&tmp.path().join("secret.key"), "secret\n", 0o600);
    let compose_path = tmp.path().join("docker-compose.yml");
    fs::copy(
        fixtures_dir().join("oci_offline.compose.yml"),
        &compose_path,
    )
    .expect("copy compose");

    let cli = || {
        let mut c = Command::new(&bin);
        c.current_dir(tmp.path())
            .env("FALSIM_HOME", &home)
            .env("FALSIM_OCI_OFFLINE", "1")
            .env_remove("COMPOSE_PROFILES");
        c
    };

    // 3. CLI: from-compose -> JSON file.
    let converted_json = tmp.path().join("converted.json");
    run_cmd(cli().args([
        "from-compose",
        compose_path.to_str().unwrap(),
        "-o",
        converted_json.to_str().unwrap(),
    ]));
    let spec_obj: Value =
        serde_json::from_str(&fs::read_to_string(&converted_json).unwrap()).unwrap();
    assert_eq!(spec_obj["name"], "oci-e2e");
    assert_eq!(spec_obj["nodes"].as_array().unwrap().len(), 1);
    assert_eq!(spec_obj["nodes"][0]["image"], "oci-archive:./test-app.tar");
    assert_eq!(spec_obj["nodes"][0]["disk_mount"], "/data");
    assert_eq!(spec_obj["nodes"][0]["disk_mib"], 16);
    assert_eq!(
        spec_obj["nodes"][0]["aliases"],
        json!(["probe-host.local", "probe.alias"])
    );
    assert_eq!(
        spec_obj["nodes"][0]["extra_hosts"],
        json!(["peer.ext:10.0.0.99"])
    );

    // 4. Pull archive and verify shared catalog preserves original layer blobs.
    let pull_out = run_cmd(cli().args(["pull", compose_path.to_str().unwrap(), "--json"]));
    let pulled = serde_json::from_slice::<Value>(&pull_out.stdout).unwrap()["images"]
        .as_array()
        .unwrap()
        .clone();
    assert_eq!(pulled.len(), 1);
    let erofs = Path::new(pulled[0]["erofs_path"].as_str().unwrap());
    let blobs = home.join("blobs/sha256");
    assert_eq!(erofs.parent().unwrap(), blobs);
    assert_eq!(
        erofs.file_name().unwrap().to_str().unwrap(),
        sha256_hex(&fs::read(erofs).unwrap())
    );
    let mut home_entries: Vec<String> = fs::read_dir(&home)
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    home_entries.sort();
    assert_eq!(home_entries, vec!["blobs", "falsim.sqlite"]);

    let catalog = rusqlite::Connection::open_with_flags(
        home.join("falsim.sqlite"),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .expect("open catalog");
    let mut stmt = catalog
        .prepare("SELECT blob_digest FROM layers ORDER BY ordinal")
        .unwrap();
    let layer_ids: Vec<String> = stmt
        .query_map([], |r| r.get(0))
        .unwrap()
        .map(|r| r.unwrap())
        .collect();
    assert_eq!(layer_ids.len(), 3);

    let mut archive_blobs = BTreeMap::new();
    let mut tar_reader = tar::Archive::new(fs::File::open(&archive_path).unwrap());
    for entry in tar_reader.entries().unwrap() {
        let mut entry = entry.unwrap();
        let p = entry.path().unwrap().to_string_lossy().into_owned();
        if let Some(hex) = p.strip_prefix("blobs/sha256/") {
            let mut buf = Vec::new();
            std::io::Read::read_to_end(&mut entry, &mut buf).unwrap();
            archive_blobs.insert(hex.to_owned(), buf);
        }
    }
    for digest in &layer_ids {
        let name = digest.strip_prefix("sha256:").unwrap();
        assert_eq!(fs::read(blobs.join(name)).unwrap(), archive_blobs[name]);
    }
    assert_eq!(fs::read_dir(&blobs).unwrap().count(), 6);
    let pulled_layers = pulled[0]["layers"].as_array().unwrap();
    assert_eq!(pulled_layers.len(), 2);
    let base = Path::new(pulled_layers[0]["path"].as_str().unwrap());
    assert_ne!(base, erofs);
    assert_eq!(
        base.file_name().unwrap().to_str().unwrap(),
        sha256_hex(&fs::read(base).unwrap())
    );

    // 5. CLI: `run docker-compose.yml` + logs + replay --machine every.
    let run_out = run_cmd(cli().args(["run", compose_path.to_str().unwrap(), "--json"]));
    let manifest: Value = serde_json::from_slice(&run_out.stdout).unwrap();
    assert_eq!(manifest["verdict"]["state"], "passed", "{manifest}");
    assert_eq!(manifest["nodes"][0]["oci_digest"], pulled[0]["digest"]);
    assert_eq!(manifest["nodes"][0]["spec"]["layers"], pulled[0]["layers"]);
    let run_id = manifest["id"].as_str().unwrap();

    let logs_out = run_cmd(cli().args(["logs", run_id, "--node", "probe"]));
    let logs_str = String::from_utf8_lossy(&logs_out.stdout);
    assert!(logs_str.contains("ARG1=custom-arg"), "{logs_str}");
    assert!(
        logs_str.contains("OCI_COMPOSE_OK uid=1000 gid=1000 cwd=/app"),
        "{logs_str}"
    );
    let logs_pos = run_cmd(cli().args(["logs", run_id, "probe"]));
    assert_eq!(logs_pos.stdout, logs_out.stdout);

    let replay_out = run_cmd(cli().args(["replay", run_id, "--machine", "every", "--json"]));
    let replay: Value = serde_json::from_slice(&replay_out.stdout).unwrap();
    ensure_replay_ok(&replay, "oci compose cli replay");

    // 6. CLI: `explore docker-compose.yml`.
    let explore_out = run_cmd(cli().args([
        "explore",
        compose_path.to_str().unwrap(),
        "--mode",
        "flat",
        "--branches",
        "2",
        "--warm-ms",
        "0",
        "-j",
        "1",
        "--json",
    ]));
    let exp: Value = serde_json::from_slice(&explore_out.stdout).unwrap();
    assert_eq!(exp["failed"], 0, "{exp}");
    assert_eq!(exp["total_branches"], 2);
    assert_eq!(exp["passed"], 2);

    // 7. gRPC parity: FromCompose, PullImages, Start with image + file modes, Replay.
    let mut client = GrpcClient::start_in(
        tmp.path(),
        &[("FALSIM_HOME", &home_str), ("FALSIM_OCI_OFFLINE", "1")],
    )
    .await
    .expect("start grpc");
    let conv = client
        .convert_compose(&compose_path)
        .await
        .expect("from_compose");
    assert_eq!(conv["spec"]["name"], "oci-e2e");
    let pulled_grpc = client
        .pull_images(&compose_path)
        .await
        .expect("pull_images");
    let imgs = pulled_grpc["images"].as_array().unwrap();
    assert_eq!(imgs.len(), 1);
    assert_eq!(imgs[0]["layers"], pulled[0]["layers"]);

    client
        .start(json!({
            "name": "grpc-oci",
            "max_virtual_ms": 8000,
            "stop_when": "driver",
            "nodes": [{
                "name": "sdkprobe",
                "command": ["sdk-arg"],
                "role": "driver",
                "image": format!("oci-archive:{}", archive_path.display()),
                "env": [
                    "OVERRIDE_ME=from_compose",
                    "EXTRA_VAR=ok",
                    "CHECK_BIND_CONF=1",
                ],
                "files": [
                    {"path": "/etc/app.conf", "contents": "mode=sim\n", "mode": 0o444},
                    {"path": "/app/run.sh", "contents": "#!/bin/sh\n", "mode": 0o755},
                    {"path": "/app/secret.key", "contents": "secret\n", "mode": 0o600},
                ],
                "aliases": ["probe-host.local", "probe.alias"],
                "extra_hosts": ["peer.ext:10.0.0.99"],
            }]
        }))
        .await
        .expect("start grpc oci");
    client.wait_exit(None, Some(8000)).await.expect("wait exit");
    let res = client.finish(None).await.expect("finish");
    assert_eq!(res["verdict"], "passed", "{res}");
    let glogs = client
        .logs("sdkprobe")
        .await
        .expect("logs")
        .lines
        .join("\n");
    assert!(glogs.contains("ARG1=sdk-arg"), "{glogs}");
    assert!(
        glogs.contains("OCI_COMPOSE_OK uid=1000 gid=1000 cwd=/app"),
        "{glogs}"
    );
    let grep = client.replay(None, Some("every")).await.expect("replay");
    ensure_replay_ok(&grep, "grpc oci replay");
    client.close().await.expect("close");
}

#[tokio::test]
async fn local_docker_image_and_dockerfile_workflows_e2e() {
    let Some(_guest) = require_kvm_and_guest() else {
        return;
    };
    if !cfg!(target_os = "linux") || which("mkfs.erofs").is_none() {
        eprintln!("skipped: requires Linux and mkfs.erofs");
        return;
    }
    let Some(cc) = find_c_compiler(false) else {
        eprintln!("skipped: requires C compiler");
        return;
    };

    let tmp = TempDir::new("oci-docker");
    let home = tmp.path().join("home");
    fs::create_dir_all(&home).expect("create home");
    let bin = falsim_bin();

    let guest_bin = tmp.path().join("oci_guest_check");
    run_cmd(
        Command::new(&cc)
            .args(["-static", "-O2"])
            .arg(fixtures_dir().join("oci_guest_check.c"))
            .arg("-o")
            .arg(&guest_bin),
    );
    let archive_path = tmp.path().join("built-app.tar");
    build_oci_archive(&guest_bin, &archive_path);

    let arch = oci_arch();
    let wrong_arch = if arch == "arm64" { "amd64" } else { "arm64" };
    let img_id = format!("sha256:{}", "a".repeat(64));
    let wrong_id = format!("sha256:{}", "b".repeat(64));

    let state_path = tmp.path().join("mock-docker-state.json");
    let log_path = tmp.path().join("mock-docker-log.jsonl");
    fs::write(
        &state_path,
        serde_json::to_string(&json!({
            "images": {
                "mylib": {"id": img_id, "os": "linux", "arch": arch, "archive": archive_path},
                "wrongarch": {"id": wrong_id, "os": "linux", "arch": wrong_arch, "archive": archive_path},
            },
            "build": {
                "image_id": img_id,
                "os": "linux",
                "arch": arch,
                "archive": archive_path,
                "expected_platform": format!("linux/{arch}"),
                "require_load": true,
            }
        }))
        .unwrap(),
    )
    .expect("write mock state");

    let mock_docker = fixtures_dir().join("mock_docker.py");
    let home_str = home.to_string_lossy().into_owned();
    let mock_str = mock_docker.to_string_lossy().into_owned();
    let state_str = state_path.to_string_lossy().into_owned();
    let log_str = log_path.to_string_lossy().into_owned();

    let cli = || {
        let mut c = Command::new(&bin);
        c.current_dir(tmp.path())
            .env("FALSIM_HOME", &home)
            .env("FALSIM_OCI_OFFLINE", "1")
            .env("FALSIM_DOCKER", &mock_docker)
            .env("MOCK_DOCKER_STATE", &state_path)
            .env("MOCK_DOCKER_LOG", &log_path)
            .env_remove("COMPOSE_PROFILES");
        c
    };

    // 1. `falsim run --image mylib` (unprefixed local Docker image).
    let run1 = run_cmd(cli().args([
        "run",
        "--image",
        "mylib",
        "-e",
        "OVERRIDE_ME=from_compose",
        "-e",
        "EXTRA_VAR=ok",
        "--json",
    ]));
    let run1_meta: Value = serde_json::from_slice(&run1.stdout).unwrap();
    assert_eq!(run1_meta["verdict"]["state"], "passed", "{run1_meta}");
    let log1 = String::from_utf8_lossy(
        &run_cmd(cli().args(["log", run1_meta["id"].as_str().unwrap()])).stdout,
    )
    .into_owned();
    assert!(log1.contains("ARG1=default-arg"), "{log1}");
    assert!(
        log1.contains("OCI_COMPOSE_OK uid=1000 gid=1000 cwd=/app"),
        "{log1}"
    );

    let shown = run_cmd(cli().args(["show", run1_meta["id"].as_str().unwrap(), "--json"]));
    let shown_val: Value = serde_json::from_slice(&shown.stdout).unwrap();
    let args: Vec<&str> = shown_val["commands"][0]["args"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert_eq!(args.iter().filter(|a| **a == "--layer").count(), 2);
    let replay_cmd_out = run_cmd(cli().arg("run").arg("--json").args(&args[1..]));
    let replay_meta: Value = serde_json::from_slice(&replay_cmd_out.stdout).unwrap();

    let simulation = |meta: &Value| -> Value {
        let dir = Path::new(meta["dir"].as_str().unwrap());
        let conn = rusqlite::Connection::open(dir.join("falsim.sqlite")).unwrap();
        let raw: String = conn
            .query_row("SELECT manifest_json FROM session", [], |r| r.get(0))
            .unwrap();
        serde_json::from_str(&raw).unwrap()
    };
    let original = simulation(&run1_meta);
    assert_eq!(original["nodes"][0]["oci_digest"], img_id);
    assert_eq!(simulation(&replay_meta)["id"], original["id"]);

    // 2. Second run with CLI override hits cached EROFS without another `docker save`.
    let read_docker_calls = || -> Vec<Vec<String>> {
        fs::read_to_string(&log_path)
            .unwrap_or_default()
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| {
                serde_json::from_str::<Value>(l).unwrap()["argv"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|v| v.as_str().unwrap().to_owned())
                    .collect()
            })
            .collect()
    };
    assert_eq!(
        read_docker_calls()
            .iter()
            .filter(|c| c.first().map(String::as_str) == Some("save"))
            .count(),
        1
    );

    let run2 = run_cmd(cli().args([
        "run",
        "--image",
        "mylib",
        "-e",
        "OVERRIDE_ME=from_compose",
        "-e",
        "EXTRA_VAR=ok",
        "--json",
        "--",
        "cli-override",
    ]));
    let run2_meta: Value = serde_json::from_slice(&run2.stdout).unwrap();
    assert_eq!(run2_meta["verdict"]["state"], "passed", "{run2_meta}");
    let log2 = String::from_utf8_lossy(
        &run_cmd(cli().args(["log", run2_meta["id"].as_str().unwrap()])).stdout,
    )
    .into_owned();
    assert!(log2.contains("ARG1=cli-override"), "{log2}");
    assert_eq!(
        read_docker_calls()
            .iter()
            .filter(|c| c.first().map(String::as_str) == Some("save"))
            .count(),
        1
    );

    // 3. `falsim check --image mylib` across schedules.
    let chk = run_cmd(cli().args([
        "check",
        "--image",
        "mylib",
        "--schedules",
        "2",
        "-e",
        "OVERRIDE_ME=from_compose",
        "-e",
        "EXTRA_VAR=ok",
        "--json",
    ]));
    let chk_meta: Value = serde_json::from_slice(&chk.stdout).unwrap();
    assert_eq!(chk_meta["schedules"].as_array().unwrap().len(), 3);
    assert_eq!(chk_meta["differing"], 0);

    // 4. Wrong-arch local image fails closed with platform diagnostic.
    let bad = cli()
        .args(["run", "--image", "wrongarch"])
        .output()
        .unwrap();
    assert!(!bad.status.success());
    let bad_err = String::from_utf8_lossy(&bad.stderr);
    assert!(
        bad_err.contains(&format!("linux/{wrong_arch}")),
        "{bad_err}"
    );
    assert!(bad_err.contains(&format!("linux/{arch}")), "{bad_err}");

    // 5. `falsim run --dockerfile Containerfile` exercises `--load` retry fallback.
    let ctx_dir = tmp.path().join("myctx");
    fs::create_dir_all(&ctx_dir).unwrap();
    let cf = ctx_dir.join("Containerfile");
    fs::write(&cf, "FROM scratch\n").unwrap();

    let df_run = run_cmd(cli().args([
        "run",
        "--dockerfile",
        cf.to_str().unwrap(),
        "--target",
        "test",
        "--build-arg",
        "BUILD_MODE=sim",
        "-e",
        "OVERRIDE_ME=from_compose",
        "-e",
        "EXTRA_VAR=ok",
        "--json",
    ]));
    let df_meta: Value = serde_json::from_slice(&df_run.stdout).unwrap();
    assert_eq!(df_meta["verdict"]["state"], "passed", "{df_meta}");
    assert_ne!(df_meta["id"], run1_meta["id"]);
    for recording in [&run1_meta, &df_meta] {
        let log = String::from_utf8_lossy(
            &run_cmd(cli().args(["log", recording["id"].as_str().unwrap()])).stdout,
        )
        .into_owned();
        assert_eq!(log, log1);
    }

    let build_calls: Vec<Vec<String>> = read_docker_calls()
        .into_iter()
        .filter(|c| c.first().map(String::as_str) == Some("build"))
        .collect();
    assert!(build_calls.len() >= 2, "{build_calls:?}");
    let last_build = build_calls.last().unwrap();
    assert!(last_build.iter().any(|a| a == "--load"));
    assert!(last_build.iter().any(|a| a == &format!("linux/{arch}")));
    assert!(last_build.iter().any(|a| a == "--target"));
    assert!(last_build.iter().any(|a| a == "BUILD_MODE=sim"));

    // 6. Compose `build:` + `pull` + `run` + `replay --machine every`.
    write_mode_file(&ctx_dir.join("app.conf"), "mode=sim\n", 0o644);
    write_mode_file(&ctx_dir.join("run.sh"), "#!/bin/sh\n", 0o755);
    write_mode_file(&ctx_dir.join("secret.key"), "secret\n", 0o600);
    let compose_path = ctx_dir.join("compose.yaml");
    fs::copy(fixtures_dir().join("oci_build.compose.yml"), &compose_path).unwrap();

    let pull_out = run_cmd(cli().args(["pull", compose_path.to_str().unwrap(), "--json"]));
    let pulled: Value = serde_json::from_slice(&pull_out.stdout).unwrap();
    assert_eq!(pulled["images"].as_array().unwrap().len(), 1);
    assert_eq!(pulled["images"][0]["image"], "my-built-app:dev");

    let crun_out = run_cmd(cli().args(["run", compose_path.to_str().unwrap(), "--json"]));
    let cmanifest: Value = serde_json::from_slice(&crun_out.stdout).unwrap();
    assert_eq!(cmanifest["verdict"]["state"], "passed", "{cmanifest}");
    let cid = cmanifest["id"].as_str().unwrap();

    let clogs =
        String::from_utf8_lossy(&run_cmd(cli().args(["logs", cid, "--node", "probe"])).stdout)
            .into_owned();
    assert!(clogs.contains("ARG1=custom-arg"), "{clogs}");
    assert!(
        clogs.contains("OCI_COMPOSE_OK uid=1000 gid=1000 cwd=/app"),
        "{clogs}"
    );

    let creplay: Value = serde_json::from_slice(
        &run_cmd(cli().args(["replay", cid, "--machine", "every", "--json"])).stdout,
    )
    .unwrap();
    ensure_replay_ok(&creplay, "compose build replay");

    // 7. gRPC parity: Start with node `build:` specification.
    let mut client = GrpcClient::start_in(
        tmp.path(),
        &[
            ("FALSIM_HOME", &home_str),
            ("FALSIM_OCI_OFFLINE", "1"),
            ("FALSIM_DOCKER", &mock_str),
            ("MOCK_DOCKER_STATE", &state_str),
            ("MOCK_DOCKER_LOG", &log_str),
        ],
    )
    .await
    .expect("start grpc");
    client
        .start(json!({
            "name": "grpc-build",
            "max_virtual_ms": 8000,
            "stop_when": "driver",
            "nodes": [{
                "name": "sdkprobe",
                "command": ["sdk-build-arg"],
                "role": "driver",
                "build": {
                    "context": ctx_dir,
                    "dockerfile": "Containerfile",
                    "target": "test",
                    "args": {"BUILD_MODE": "sim"},
                },
                "env": ["OVERRIDE_ME=from_compose", "EXTRA_VAR=ok"],
            }]
        }))
        .await
        .expect("start grpc build");
    client.wait_exit(None, Some(8000)).await.expect("wait exit");
    let res = client.finish(None).await.expect("finish");
    assert_eq!(res["verdict"], "passed", "{res}");
    let glogs = client
        .logs("sdkprobe")
        .await
        .expect("logs")
        .lines
        .join("\n");
    assert!(glogs.contains("ARG1=sdk-build-arg"), "{glogs}");
    assert!(
        glogs.contains("OCI_COMPOSE_OK uid=1000 gid=1000 cwd=/app"),
        "{glogs}"
    );
    let rep = client.replay(None, Some("every")).await.expect("replay");
    ensure_replay_ok(&rep, "grpc build replay");
    client.close().await.expect("close");
}

#[test]
fn live_docker_hub_alpine_compose_and_replay_e2e() {
    if std::env::var("FALSIM_OCI_LIVE_TESTS").as_deref() != Ok("1") {
        return;
    }
    let Some(_guest) = require_kvm_and_guest() else {
        return;
    };
    if which("mkfs.erofs").is_none() {
        return;
    }
    let tmp = TempDir::new("oci-live-alpine");
    let home = tmp.path().join("home");
    fs::create_dir_all(&home).unwrap();
    let bin = falsim_bin();

    fs::write(tmp.path().join("greeting.txt"), "hello-from-compose\n").unwrap();
    fs::copy(
        fixtures_dir().join("oci_alpine_server.sh"),
        tmp.path().join("server.sh"),
    )
    .unwrap();
    fs::copy(
        fixtures_dir().join("oci_alpine_client.sh"),
        tmp.path().join("client.sh"),
    )
    .unwrap();
    let compose_path = tmp.path().join("docker-compose.yml");
    fs::copy(
        fixtures_dir().join("oci_alpine_live.compose.yml"),
        &compose_path,
    )
    .unwrap();

    let pull_out = run_cmd(
        Command::new(&bin)
            .current_dir(tmp.path())
            .env("FALSIM_HOME", &home)
            .env_remove("FALSIM_OCI_OFFLINE")
            .args(["pull", compose_path.to_str().unwrap(), "--json"]),
    );
    let pulled = serde_json::from_slice::<Value>(&pull_out.stdout).unwrap()["images"]
        .as_array()
        .unwrap()
        .clone();
    assert_eq!(pulled.len(), 2);
    assert_eq!(pulled[0]["image_hash"], pulled[1]["image_hash"]);

    let run_out = run_cmd(
        Command::new(&bin)
            .current_dir(tmp.path())
            .env("FALSIM_HOME", &home)
            .env("FALSIM_OCI_OFFLINE", "1")
            .args(["run", compose_path.to_str().unwrap(), "--json"]),
    );
    let manifest: Value = serde_json::from_slice(&run_out.stdout).unwrap();
    assert_eq!(manifest["verdict"]["state"], "passed", "{manifest}");
    let run_id = manifest["id"].as_str().unwrap();

    let logs = String::from_utf8_lossy(
        &run_cmd(
            Command::new(&bin)
                .current_dir(tmp.path())
                .env("FALSIM_HOME", &home)
                .env("FALSIM_OCI_OFFLINE", "1")
                .args(["logs", run_id, "--node", "client"]),
        )
        .stdout,
    )
    .into_owned();
    assert!(logs.contains("GOT:hello-from-compose"), "{logs}");

    let replay: Value = serde_json::from_slice(
        &run_cmd(
            Command::new(&bin)
                .current_dir(tmp.path())
                .env("FALSIM_HOME", &home)
                .env("FALSIM_OCI_OFFLINE", "1")
                .args(["replay", run_id, "--machine", "every", "--json"]),
        )
        .stdout,
    )
    .unwrap();
    ensure_replay_ok(&replay, "live alpine replay");
}

#[test]
fn live_docker_hub_valkey_compose_and_replay_e2e() {
    if std::env::var("FALSIM_OCI_LIVE_TESTS").as_deref() != Ok("1") {
        return;
    }
    let Some(_guest) = require_kvm_and_guest() else {
        return;
    };
    if which("mkfs.erofs").is_none() {
        return;
    }
    let tmp = TempDir::new("oci-live-valkey");
    let home = tmp.path().join("home");
    fs::create_dir_all(&home).unwrap();
    let bin = falsim_bin();

    fs::copy(
        fixtures_dir().join("oci_valkey_client.sh"),
        tmp.path().join("valkey_client.sh"),
    )
    .unwrap();
    let compose_path = tmp.path().join("docker-compose.yml");
    fs::copy(
        fixtures_dir().join("oci_valkey_live.compose.yml"),
        &compose_path,
    )
    .unwrap();

    let run_out = run_cmd(
        Command::new(&bin)
            .current_dir(tmp.path())
            .env("FALSIM_HOME", &home)
            .env_remove("FALSIM_OCI_OFFLINE")
            .args(["run", compose_path.to_str().unwrap(), "--json"]),
    );
    let manifest: Value = serde_json::from_slice(&run_out.stdout).unwrap();
    assert_eq!(manifest["verdict"]["state"], "passed", "{manifest}");
    let run_id = manifest["id"].as_str().unwrap();

    let logs = String::from_utf8_lossy(
        &run_cmd(
            Command::new(&bin)
                .current_dir(tmp.path())
                .env("FALSIM_HOME", &home)
                .args(["logs", run_id, "--node", "client"]),
        )
        .stdout,
    )
    .into_owned();
    assert!(logs.contains("VALKEY_OK"), "{logs}");

    let replay: Value = serde_json::from_slice(
        &run_cmd(
            Command::new(&bin)
                .current_dir(tmp.path())
                .env("FALSIM_HOME", &home)
                .args(["replay", run_id, "--machine", "every", "--json"]),
        )
        .stdout,
    )
    .unwrap();
    ensure_replay_ok(&replay, "live valkey replay");
}
