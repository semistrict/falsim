//! Regenerate the cluster server and Python bindings from the repository root.
use std::{fs, process::Command};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let proto = "proto/falsim/cluster/v1/cluster.proto";
    let out = std::env::current_dir()?.join("target/protobuf");
    fs::create_dir_all(&out)?;
    tonic_prost_build::configure()
        .build_client(false)
        .out_dir(&out)
        .compile_protos(&[proto], &["proto"])?;
    let status = Command::new("python3")
        .args(["-m", "grpc_tools.protoc", "-Iproto"])
        .arg(format!("--python_out={}", out.display()))
        .arg(format!("--grpclib_python_out={}", out.display()))
        .arg(proto)
        .status()?;
    if !status.success() {
        return Err("Python protobuf generation failed".into());
    }
    let python = out.join("falsim/cluster/v1");
    let grpc = fs::read_to_string(python.join("cluster_grpc.py"))?
        .replace(
            "falsim.cluster.v1.cluster_pb2.",
            "falsim_dot_cluster_dot_v1_dot_cluster__pb2.",
        )
        .replace(
            "import falsim.cluster.v1.cluster_pb2\n",
            "from . import cluster_pb2 as falsim_dot_cluster_dot_v1_dot_cluster__pb2\n",
        );
    fs::write("sdk/python/falsim/_proto/cluster_grpc.py", grpc)?;
    fs::copy(
        python.join("cluster_pb2.py"),
        "sdk/python/falsim/_proto/cluster_pb2.py",
    )?;
    fs::copy(
        out.join("falsim.cluster.v1.rs"),
        "crates/falsim-core/src/cluster_proto.rs",
    )?;
    Ok(())
}
