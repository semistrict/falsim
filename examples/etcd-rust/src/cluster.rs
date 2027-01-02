//! 3-node etcd v3.5.21 + proxy + driver cluster specification for Falsim.

use std::path::{Path, PathBuf};

use falsim_test::ClusterSpecFile;
use falsim_test::spec::{NetworkSpecFile, NodeSpecFile};

use crate::proxy;
use crate::symbols::sym;

/// Multi-arch manifest list for official `quay.io/coreos/etcd:v3.5.21`
/// (resolves both `linux/amd64` and `linux/arm64`).
pub const ETCD_IMAGE: &str = "quay.io/coreos/etcd:v3.5.21@sha256:a3ccd299377af4b9968d8cbaaf9722fe354297f11908f74a846075e1e5f4ee89";

/// Member names of the 3-node etcd Raft cluster.
pub const ETCD_NODES: [&str; 3] = ["etcd1", "etcd2", "etcd3"];

/// Locates the shared `runtime/` directory bundled into `/app` on guest nodes.
pub fn locate_runtime_dir() -> PathBuf {
    for candidate in [
        PathBuf::from("runtime"),
        PathBuf::from("examples/etcd-rust/runtime"),
        Path::new(env!("CARGO_MANIFEST_DIR")).join("runtime"),
    ] {
        if candidate.is_dir() {
            return candidate;
        }
    }
    PathBuf::from("runtime")
}

fn etcd_node_spec(name: &str, clock_skew_ms: i64) -> NodeSpecFile {
    NodeSpecFile {
        name: name.into(),
        image: Some(ETCD_IMAGE.into()),
        mem_mib: Some(256),
        disk_mib: Some(192),
        disk_mount: Some("/etcd-data".into()),
        clock_skew_ms,
        command: vec![
            "/usr/local/bin/etcd".into(),
            format!("--name={name}"),
            "--data-dir=/etcd-data/node".into(),
            "--listen-client-urls=http://0.0.0.0:2379".into(),
            format!("--advertise-client-urls=http://{name}:2379"),
            "--listen-peer-urls=http://0.0.0.0:2380".into(),
            format!("--initial-advertise-peer-urls=http://{name}:2380"),
            "--initial-cluster=etcd1=http://etcd1:2380,etcd2=http://etcd2:2380,etcd3=http://etcd3:2380".into(),
            "--initial-cluster-token=falsim-etcd".into(),
            "--initial-cluster-state=new".into(),
            "--heartbeat-interval=50".into(),
            "--election-timeout=250".into(),
            "--quota-backend-bytes=33554432".into(),
            "--auto-compaction-retention=0".into(),
            "--log-level=error".into(),
        ],
        ..NodeSpecFile::default()
    }
}

/// Builds the 5-node cluster spec (`etcd1..3`, `proxy`, and `driver`) for the
/// given read mode (`"linearizable"` or `"serializable"`).
pub fn spec(mode: &str) -> ClusterSpecFile {
    ClusterSpecFile {
        name: format!("etcd-{mode}"),
        symbols: sym::ALL.iter().map(|s| (*s).to_owned()).collect(),
        network: NetworkSpecFile {
            latency_ms: Some(1),
            jitter_us: Some(200),
            ..NetworkSpecFile::default()
        },
        nodes: vec![
            etcd_node_spec("etcd1", 0),
            etcd_node_spec("etcd2", 17),
            etcd_node_spec("etcd3", 37),
            NodeSpecFile {
                name: "proxy".into(),
                mem_mib: Some(128),
                env: vec![format!("{}=1", proxy::ENV_VAR)],
                entrypoint: Some(vec!["/app/.falsim-test".into()]),
                command: vec![
                    "--exact".into(),
                    "reply_proxy".into(),
                    "--ignored".into(),
                    "--nocapture".into(),
                    "--test-threads=1".into(),
                ],
                ..NodeSpecFile::default()
            },
            NodeSpecFile {
                name: "driver".into(),
                mem_mib: Some(128),
                env: vec![format!("ETCD_READ_MODE={mode}")],
                ..NodeSpecFile::default()
            },
        ],
        ..ClusterSpecFile::default()
    }
}
