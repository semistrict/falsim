//! Regenerate the Rust gRPC cluster server bindings from the repository root.
use std::fs;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let proto = "proto/falsim/cluster/v1/cluster.proto";
    let out = std::env::current_dir()?.join("target/protobuf");
    fs::create_dir_all(&out)?;
    tonic_prost_build::configure()
        .build_client(false)
        .out_dir(&out)
        .compile_protos(&[proto], &["proto"])?;
    fs::copy(
        out.join("falsim.cluster.v1.rs"),
        "crates/falsim-core/src/cluster_proto.rs",
    )?;
    Ok(())
}
