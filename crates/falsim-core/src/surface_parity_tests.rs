//! Fast surface-parity contract tests (no KVM required).
//!
//! Ensures every field of [`ClusterSpecFile`], [`NodeSpecFile`],
//! [`NemesisSpecFile`], [`NetworkSpecFile`], and [`FaultSpecFile`] round-trips
//! cleanly across gRPC (`StartParams` / `ExploreParams`), Docker Compose
//! (`compose::parse_compose_str`), and the Hotbed remote request payload
//! (`HotbedExploreRequest`) without silent field drops.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use falsim_trace::cluster::{
    ClusterSpecFile, DockerBuildSpec, FaultSpecFile, LinkSpecFile, NemesisSpecFile,
    NetworkSpecFile, NodeFileSpec, NodeSpecFile,
};
use falsim_trace::ebpf::{
    EbpfAttach, EbpfCmpOp, EbpfCond, EbpfExpr, EbpfHook, EbpfProgram, EbpfSpec, EbpfStmt,
};
use falsim_vmm::{ClockSource, CpuModel};

use crate::cluster_grpc::{ServeDefaults, decode_explore_params_spec, decode_start_params_spec};
use crate::compose::{from_compose_file, parse_compose_str};
use crate::home::{Guest, Home};
use crate::hotbed_backend::{
    HotbedExploreRequest, HotbedManagedArtifact, HotbedOverrides, estimate_hotbed_mem_bytes,
};

fn test_defaults() -> ServeDefaults {
    ServeDefaults {
        home: Home::at(PathBuf::from("/tmp/falsim-parity-home"))
            .expect("construct parity test Home"),
        guest: Guest {
            kernel: PathBuf::from("/tmp/vmlinux"),
            initrd: PathBuf::from("/tmp/initrd"),
            kernel_debug: None,
        },
        cpu: CpuModel::V3,
        clock: ClockSource::Exits,
        workdir: PathBuf::from("/workspace"),
    }
}

/// Builds a [`ClusterSpecFile`] with every single field populated to a
/// non-default sentinel value. Adding a field to `ClusterSpecFile`,
/// `NodeSpecFile`, `NemesisSpecFile`, `NetworkSpecFile`, or `FaultSpecFile`
/// without updating this literal fails to compile, forcing parity tests to
/// cover the new field.
fn full_cluster_spec() -> ClusterSpecFile {
    let mut build_args = BTreeMap::new();
    build_args.insert("MODE".to_string(), "test".to_string());

    ClusterSpecFile {
        name: "parity-cluster".to_string(),
        mem_mib: Some(256),
        cores: Some(2),
        stop_when: Some("driver".to_string()),
        max_virtual_ms: Some(45_000),
        slice_us: Some(75),
        sched_fuzz_ppm: 12_500,
        packages: vec!["nixpkgs#busybox".to_string()],
        network: NetworkSpecFile {
            subnet: Some("10.42.0.0/24".to_string()),
            latency_ms: Some(3),
            latency_us: Some(3_500),
            jitter_ms: Some(1),
            jitter_us: Some(250),
            drop_ppm: Some(500),
            duplicate_ppm: Some(250),
            links: vec![LinkSpecFile {
                from: "n1".to_string(),
                to: "n2".to_string(),
                latency_ms: Some(5),
                latency_us: Some(5_100),
                jitter_ms: Some(2),
                jitter_us: Some(300),
                drop_ppm: Some(1_000),
            }],
        },
        faults: vec![
            FaultSpecFile {
                after_signal: Some("commit".into()),
                after_probe: None,
                after_probe_node: None,
                once: true,
                at_ms: 1_200,
                kind: "set_disk_error".to_string(),
                groups: vec![vec!["n1".to_string()], vec!["n2".to_string()]],
                blocked: vec![("n1".to_string(), "n2".to_string())],
                node: Some("n1".to_string()),
                until_ms: Some(2_400),
                io_error_ppm: Some(50_000),
            },
            FaultSpecFile {
                after_signal: None,
                after_probe: Some("handoff_accepted".into()),
                after_probe_node: Some("n1".into()),
                once: true,
                at_ms: 0,
                kind: "asymmetric_partition".to_string(),
                groups: Vec::new(),
                blocked: vec![("n2".to_string(), "n1".to_string())],
                node: None,
                until_ms: None,
                io_error_ppm: None,
            },
        ],
        nemesis: Some(NemesisSpecFile {
            tick_ms: 80,
            partition_prob_ppm: 100_000,
            heal_prob_ppm: 200_000,
            crash_prob_ppm: 75_000,
            restart_prob_ppm: 250_000,
            replace_prob_ppm: 15_000,
            max_crashed: 2,
            clog_prob_ppm: 25_000,
            pause_prob_ppm: 30_000,
            asymmetric_partition_prob_ppm: 10_000,
            clock_step_prob_ppm: 5_000,
            max_clock_step_ms: 500,
            clock_drift_prob_ppm: 4_000,
            max_clock_drift_ppm: 1_500,
            disk_stall_prob_ppm: 8_000,
            max_disk_stall_ms: 400,
            disk_error_prob_ppm: 9_000,
            max_disk_error_ms: 600,
            disk_error_io_ppm: 80_000,
            protect_nodes: vec!["n2".to_string()],
        }),
        corpus_in: Some(PathBuf::from("/workspace/corpus-in.json")),
        corpus_out: Some(PathBuf::from("/workspace/corpus-out.json")),
        trigger_probes: vec!["raft.append_entries".to_string(), "syscall:fsync".to_string()],
        trigger_uprobes: true,
        ebpf: vec![EbpfSpec::Program(EbpfProgram {
            name: Some("cluster-prog".to_string()),
            track_procs: Vec::new(),
            hooks: vec![
                EbpfHook {
                    attach: EbpfAttach::Fentry {
                        func: "ksys_sync".to_string(),
                    },
                    filter: None,
                    ops: vec![EbpfStmt::Probe {
                        name: "ebpf_cluster_sync".to_string(),
                    }],
                },
                EbpfHook::uprobe_self("app.Handle"),
                EbpfHook::uprobe("/usr/lib/libsqlite3.so.0", "sqlite3Pager*"),
            ],
        })],
        nodes: vec![
            NodeSpecFile {
                name: "n1".to_string(),
                ip: Some("10.42.0.10".to_string()),
                root: Some(PathBuf::from("/workspace/roots/n1.erofs")),
                root_hash: Some("sha256:deadbeef".to_string()),
                packages: vec!["nixpkgs#coreutils".to_string()],
                image: Some("alpine:3.20".to_string()),
                build: Some(DockerBuildSpec {
                    context: PathBuf::from("/workspace/docker"),
                    dockerfile: Some(PathBuf::from("Dockerfile.test")),
                    target: Some("runtime".to_string()),
                    args: build_args,
                }),
                entrypoint: Some(vec!["/bin/entrypoint".to_string()]),
                cwd: Some("/srv/app".to_string()),
                command: vec!["/bin/app".to_string(), "--serve".to_string()],
                env: vec!["APP_ENV=sim".to_string()],
                uid: Some(1000),
                gid: Some(1000),
                mem_mib: Some(512),
                cores: Some(2),
                clock_skew_ms: -25,
                clock_drift_ppm: 400,
                role: Some("service".to_string()),
                zone: Some("us-east-1a".to_string()),
                rack: Some("rack-1".to_string()),
                dc: Some("dc-east".to_string()),
                display: true,
                display_width: Some(1024),
                display_height: Some(768),
                disk_mib: Some(128),
                disk_image: Some(PathBuf::from("/workspace/disks/base.img")),
                disk_mount: Some("/var/lib/data".to_string()),
                nested_kvm: true,
                mounts: vec![falsim_trace::cluster::SourceMount {
                    source: PathBuf::from("/workspace/src"),
                    target: "/src".into(),
                    read_only: true,
                    follow_external_symlinks: false,
                }],
                files: vec![NodeFileSpec {
                    path: "/etc/app.conf".to_string(),
                    contents: "mode=deterministic\n".to_string(),
                    mode: Some(0o644),
                }],
                aliases: vec!["primary".to_string()],
                extra_hosts: vec!["peer.local:10.42.0.11".to_string()],
                ebpf: vec![
                    EbpfSpec::Program(EbpfProgram {
                        name: Some("node-prog".to_string()),
                        track_procs: vec!["app".to_string()],
                        hooks: vec![EbpfHook {
                            attach: EbpfAttach::Fexit {
                                func: "ext4_buffered_write_iter".to_string(),
                            },
                            filter: Some(EbpfCond::And {
                                conds: vec![
                                    EbpfCond::ProcEq {
                                        name: "app".to_string(),
                                    },
                                    EbpfCond::Cmp {
                                        op: EbpfCmpOp::Gt,
                                        lhs: EbpfExpr::Retval,
                                        rhs: EbpfExpr::Int { value: 0 },
                                    },
                                ],
                            }),
                            ops: vec![EbpfStmt::Probe {
                                name: "ebpf_node_write".to_string(),
                            }],
                        }],
                    }),
                    EbpfSpec::Object {
                        name: Some("raw-obj".to_string()),
                        track_procs: vec!["app".to_string()],
                        bytes: b"\x7fELF\x02\x01\x01\x00".to_vec(),
                    },
                    EbpfSpec::RustSource {
                        name: Some("aya-src".to_string()),
                        track_procs: vec!["app".to_string()],
                        source: "mod guard {}".to_string(),
                    },
                ],
            },
            NodeSpecFile {
                name: "n2".to_string(),
                ip: Some("10.42.0.11".to_string()),
                root: Some(PathBuf::from("nbd+unix:///tmp/n2.sock")),
                root_hash: Some("cladefs:t/c@1:abcd".to_string()),
                packages: Vec::new(),
                image: None,
                build: None,
                entrypoint: None,
                cwd: None,
                command: vec!["/bin/driver".to_string()],
                env: Vec::new(),
                uid: None,
                gid: None,
                mem_mib: None,
                cores: None,
                clock_skew_ms: 0,
                clock_drift_ppm: 0,
                role: Some("driver".to_string()),
                zone: None,
                rack: None,
                dc: None,
                display: false,
                display_width: None,
                display_height: None,
                disk_mib: None,
                disk_image: None,
                disk_mount: None,
                nested_kvm: false,
                files: Vec::new(),
                mounts: Vec::new(),
                aliases: Vec::new(),
                extra_hosts: Vec::new(),
                ebpf: Vec::new(),
            },
        ],
    }
}

#[test]
fn grpc_start_params_preserves_cluster_and_node_spec_fields() {
    let original = full_cluster_spec();
    let json = serde_json::to_string(&original).expect("serialize full ClusterSpecFile");
    let decoded = decode_start_params_spec(&json, &test_defaults())
        .expect("decode ClusterSpecFile into StartParams");

    // Interactive Start does not consume explore-only fields (corpus_in,
    // corpus_out, trigger_probes). Every other ClusterSpecFile and NodeSpecFile
    // field must survive verbatim.
    let mut expected = original;
    expected.corpus_in = None;
    expected.corpus_out = None;
    expected.trigger_probes.clear();
    expected.trigger_uprobes = false;

    assert_eq!(decoded, expected);
}

#[test]
fn grpc_explore_params_preserves_cluster_and_node_spec_fields() {
    let original = full_cluster_spec();
    let mut val = serde_json::to_value(&original).expect("serialize full ClusterSpecFile");
    // Use distinct spec-level vs call-level trigger probes and corpus paths so
    // a swap or missed resolve_path() fails immediately.
    val["spec_trigger_probes"] = serde_json::json!(original.trigger_probes);
    val["trigger_probes"] = serde_json::json!(["cli.override_probe"]);
    val["spec_trigger_uprobes"] = serde_json::json!(original.trigger_uprobes);
    val["trigger_uprobes"] = serde_json::json!(true);
    val["spec_corpus_in"] = serde_json::json!("corpus-in.json");
    val["spec_corpus_out"] = serde_json::json!("corpus-out.json");
    val["corpus_in"] = serde_json::json!("rel/override-in.json");
    val["corpus_out"] = serde_json::json!("rel/override-out.json");
    let json = serde_json::to_string(&val).expect("serialize ExploreParams payload");

    let (decoded_spec, opts) = decode_explore_params_spec(&json, &test_defaults())
        .expect("decode ClusterSpecFile into ExploreParams");

    assert_eq!(
        opts.corpus_in,
        Some(PathBuf::from("/workspace/rel/override-in.json"))
    );
    assert_eq!(
        opts.corpus_out,
        Some(PathBuf::from("/workspace/rel/override-out.json"))
    );
    assert_eq!(opts.trigger_probes, vec!["cli.override_probe"]);
    assert!(opts.trigger_uprobes);
    assert_eq!(opts.sched_fuzz_ppm, original.sched_fuzz_ppm);

    assert_eq!(decoded_spec, original);
}

#[test]
fn compose_parser_preserves_x_falsim_cluster_and_node_fields() {
    let yaml = r#"
name: compose-parity
x-falsim:
  mem_mib: 256
  cores: 2
  stop_when: driver
  max_virtual_ms: 45000
  slice_us: 75
  sched_fuzz_ppm: 12500
  packages:
    - nixpkgs#busybox
  network:
    subnet: 10.42.0.0/24
    latency_ms: 3
    jitter_us: 250
    drop_ppm: 500
    duplicate_ppm: 250
    links:
      - from: n1
        to: n2
        latency_us: 5100
        drop_ppm: 1000
  faults:
    - at_ms: 1200
      after_signal: commit
      once: true
      kind: set_disk_error
      node: n1
      until_ms: 2400
      io_error_ppm: 50000
    - at_ms: 0
      after_probe: wal.Save
      after_probe_node: n1
      once: true
      kind: crash
      node: n2
  nemesis:
    tick_ms: 80
    partition_prob_ppm: 100000
    heal_prob_ppm: 200000
    crash_prob_ppm: 75000
    restart_prob_ppm: 250000
    replace_prob_ppm: 15000
    max_crashed: 2
    clog_prob_ppm: 25000
    pause_prob_ppm: 30000
    asymmetric_partition_prob_ppm: 10000
    clock_step_prob_ppm: 5000
    max_clock_step_ms: 500
    clock_drift_prob_ppm: 4000
    max_clock_drift_ppm: 1500
    disk_stall_prob_ppm: 8000
    max_disk_stall_ms: 400
    disk_error_prob_ppm: 9000
    max_disk_error_ms: 600
    disk_error_io_ppm: 80000
    protect_nodes:
      - n2
  corpus_in: /workspace/corpus-in.json
  corpus_out: /workspace/corpus-out.json
  trigger_probes:
    - raft.append_entries
    - syscall:fsync
  trigger_uprobes: true
  uprobes:
    - "app.Handle*"
  ebpf:
    - kind: program
      name: compose-cluster-ebpf
      hooks:
        - attach:
            kind: fentry
            func: ksys_sync
          ops:
            - kind: probe
              name: ebpf_compose_sync
        - attach:
            kind: uprobe
            path: /usr/local/bin/app
            symbol: app.Handle
        - attach:
            kind: uprobe
            path: /usr/lib/libsqlite3.so.0
            symbol: sqlite3Pager*
services:
  n1:
    command: ["/bin/app", "--serve"]
    working_dir: /srv/app
    user: "1000:1000"
    environment:
      APP_ENV: sim
    hostname: primary
    extra_hosts:
      - "peer.local:10.42.0.11"
    x-falsim:
      ip: 10.42.0.10
      role: service
      zone: us-east-1a
      rack: rack-1
      dc: dc-east
      root: /workspace/roots/n1.erofs
      root_hash: sha256:deadbeef
      mem_mib: 512
      cores: 2
      clock_skew_ms: -25
      clock_drift_ppm: 400
      display: true
      display_width: 1024
      display_height: 768
      disk_mib: 128
      disk_image: /workspace/disks/base.img
      disk_mount: /var/lib/data
      nested_kvm: true
      files:
        - path: /etc/app.conf
          contents: "mode=deterministic\n"
          mode: 420
      uprobes:
        "/usr/lib/libsqlite3.so.0":
          - sqlite3_step
          - "sqlite3_close*"
      ebpf:
        - kind: program
          name: compose-node-ebpf
          hooks:
            - attach:
                kind: fexit
                func: vfs_write
              filter:
                kind: cmp
                op: gt
                lhs:
                  kind: retval
                rhs:
                  kind: int
                  value: 0
              ops:
                - kind: probe_max
                  name: ebpf_write
                  value:
                    kind: retval
  n2:
    image: alpine:3.20
    entrypoint: ["/bin/entrypoint"]
    command: ["/bin/driver"]
    x-falsim:
      ip: 10.42.0.11
      role: driver
"#;

    let spec = parse_compose_str(yaml, Path::new("/workspace"), "fallback")
        .expect("parse full parity Compose file");

    assert_eq!(spec.name, "compose-parity");
    assert_eq!(spec.mem_mib, Some(256));
    assert_eq!(spec.cores, Some(2));
    assert_eq!(spec.stop_when.as_deref(), Some("driver"));
    assert_eq!(spec.max_virtual_ms, Some(45_000));
    assert_eq!(spec.slice_us, Some(75));
    assert_eq!(spec.sched_fuzz_ppm, 12_500);
    assert_eq!(spec.packages, vec!["nixpkgs#busybox"]);
    assert_eq!(spec.corpus_in, Some(PathBuf::from("/workspace/corpus-in.json")));
    assert_eq!(spec.corpus_out, Some(PathBuf::from("/workspace/corpus-out.json")));
    assert_eq!(
        spec.trigger_probes,
        vec!["raft.append_entries", "syscall:fsync"]
    );
    assert!(spec.trigger_uprobes);
    assert_eq!(spec.ebpf.len(), 2);
    assert_eq!(spec.network.subnet.as_deref(), Some("10.42.0.0/24"));
    assert_eq!(spec.network.links.len(), 1);
    assert_eq!(spec.faults.len(), 2);
    assert_eq!(spec.faults[0].after_signal.as_deref(), Some("commit"));
    assert!(spec.faults[0].once);
    assert_eq!(spec.faults[0].until_ms, Some(2_400));
    assert_eq!(spec.faults[0].io_error_ppm, Some(50_000));
    assert_eq!(spec.faults[1].after_probe.as_deref(), Some("wal.Save"));
    assert_eq!(spec.faults[1].after_probe_node.as_deref(), Some("n1"));
    assert!(spec.faults[1].once);

    let nem = spec.nemesis.as_ref().expect("nemesis preserved");
    assert_eq!(nem.replace_prob_ppm, 15_000);
    assert_eq!(nem.disk_stall_prob_ppm, 8_000);
    assert_eq!(nem.disk_error_io_ppm, 80_000);
    assert_eq!(nem.protect_nodes, vec!["n2"]);

    let n1 = &spec.nodes[0];
    assert_eq!(n1.name, "n1");
    assert_eq!(n1.root, Some(PathBuf::from("/workspace/roots/n1.erofs")));
    assert_eq!(n1.root_hash.as_deref(), Some("sha256:deadbeef"));
    assert_eq!(n1.zone.as_deref(), Some("us-east-1a"));
    assert_eq!(n1.rack.as_deref(), Some("rack-1"));
    assert_eq!(n1.dc.as_deref(), Some("dc-east"));
    assert_eq!(n1.clock_skew_ms, -25);
    assert_eq!(n1.clock_drift_ppm, 400);
    assert!(n1.display);
    assert_eq!(n1.display_width, Some(1024));
    assert_eq!(n1.display_height, Some(768));
    assert_eq!(n1.disk_mib, Some(128));
    assert_eq!(n1.disk_image, Some(PathBuf::from("/workspace/disks/base.img")));
    assert_eq!(n1.disk_mount.as_deref(), Some("/var/lib/data"));
    assert!(n1.nested_kvm);
    assert_eq!(n1.aliases, vec!["primary"]);
    assert_eq!(n1.extra_hosts, vec!["peer.local:10.42.0.11"]);
    assert_eq!(n1.ebpf.len(), 2);
    assert_eq!(
        n1.ebpf[1],
        EbpfSpec::uprobes(
            "/usr/lib/libsqlite3.so.0",
            ["sqlite3_step", "sqlite3_close*"]
        )
    );
}

#[test]
fn compose_rejects_out_of_range_sched_fuzz_ppm() {
    let yaml = r#"
x-falsim:
  sched_fuzz_ppm: 1000001
services:
  n1:
    image: alpine:3.20
    command: ["/bin/true"]
"#;
    let err = parse_compose_str(yaml, Path::new("/workspace"), "bad")
        .expect_err("sched_fuzz_ppm > 1_000_000 must be rejected");
    assert!(
        err.to_string().contains("sched_fuzz_ppm"),
        "unexpected error: {err:#}"
    );
}

#[test]
fn hotbed_explore_request_preserves_full_cluster_spec() {
    let original = full_cluster_spec();
    let sha = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let req = HotbedExploreRequest {
        spec: original.clone(),
        options: serde_json::json!({
            "mode": "guided",
            "branches": 16,
            "sched_fuzz_ppm": 12_500,
        }),
        known_probes: vec!["raft.append_entries".to_string()],
        shards: 2,
        arch: Some("amd64".to_string()),
        node: Some("ubu1".to_string()),
        mem_bytes: Some(estimate_hotbed_mem_bytes(&original, 4)),
        cpus: Some(4),
        timeout_seconds: Some(600),
        want_report_html: true,
        want_repro: true,
        override_spec: Some(HotbedOverrides {
            falsim: Some(HotbedManagedArtifact {
                url: "https://example.test/falsim".to_string(),
                sha256: sha.to_string(),
                version: Some("v0.3.0".to_string()),
            }),
            kernel: None,
            initrd: None,
        }),
    };
    let serialized = serde_json::to_value(&req).expect("serialize HotbedExploreRequest");
    let round_tripped: ClusterSpecFile =
        serde_json::from_value(serialized["spec"].clone()).expect("round-trip Hotbed spec");
    assert_eq!(round_tripped, original);
    assert_eq!(serialized["arch"], "amd64");
    assert_eq!(serialized["node"], "ubu1");
    assert_eq!(serialized["cpus"], 4);
    assert_eq!(serialized["timeout_seconds"], 600);
    assert_eq!(serialized["want_report_html"], true);
    assert_eq!(serialized["want_repro"], true);
    assert_eq!(serialized["override"]["falsim"]["sha256"], sha);
    assert_eq!(serialized["override"]["falsim"]["url"], "https://example.test/falsim");
    assert!(serialized.get("override_spec").is_none());
}

#[test]
fn compose_cross_dir_export_preserves_root_uri_and_hash() {
    let tmp = std::env::temp_dir().join(format!(
        "falsim-compose-uri-parity-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&tmp);
    let src_dir = tmp.join("compose-src");
    let out_dir = tmp.join("exported");
    std::fs::create_dir_all(&src_dir).expect("create compose-src dir");

    let compose_path = src_dir.join("compose.yaml");
    let out_path = out_dir.join("cluster.json");
    std::fs::write(
        &compose_path,
        r#"
name: uri-export
x-falsim:
  corpus_in: seed-corpus.json
  corpus_out: out-corpus.json
services:
  n1:
    command: ["/bin/true"]
    x-falsim:
      root: "nbd+unix:///tmp/cladefs-root.sock"
      root_hash: "cladefs:tenant/cell@7:0123456789abcdef"
"#,
    )
    .expect("write compose.yaml");

    let abs_src_dir = std::fs::canonicalize(&src_dir).expect("canonicalize compose-src");
    let spec = from_compose_file(&compose_path, Some(&out_path)).expect("export compose");
    assert_eq!(
        spec.nodes[0].root,
        Some(PathBuf::from("nbd+unix:///tmp/cladefs-root.sock"))
    );
    assert_eq!(
        spec.nodes[0].root_hash.as_deref(),
        Some("cladefs:tenant/cell@7:0123456789abcdef")
    );
    assert_eq!(spec.corpus_in, Some(abs_src_dir.join("seed-corpus.json")));
    assert_eq!(spec.corpus_out, Some(abs_src_dir.join("out-corpus.json")));

    let saved: ClusterSpecFile = serde_json::from_str(
        &std::fs::read_to_string(&out_path).expect("read exported cluster.json"),
    )
    .expect("parse exported cluster.json");
    assert_eq!(saved.nodes[0].root, spec.nodes[0].root);
    assert_eq!(saved.nodes[0].root_hash, spec.nodes[0].root_hash);
    assert_eq!(saved.corpus_in, spec.corpus_in);
    assert_eq!(saved.corpus_out, spec.corpus_out);

    let _ = std::fs::remove_dir_all(&tmp);
}
