#!/usr/bin/env python3
"""Compile VM test binaries once and pack per-job tarballs under .ci-artifacts/."""

import argparse
import json
import os
import subprocess
import sys
import tarfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
OUT_DIR = ROOT / ".ci-artifacts"

FULL_CARGO_ARGS = [
    "cargo",
    "test",
    "--locked",
    "--no-run",
    "--message-format=json-render-diagnostics",
    "-p",
    "falsim",
    "-p",
    "falsim-vmm",
    "-p",
    "falsim-core",
    "-p",
    "falsim-test",
    "--lib",
    "--test",
    "rust_suite",
    "--test",
    "explore",
    "--test",
    "antithesis_e2e",
    "--test",
    "oci_compose_e2e",
    "--test",
    "explore_faults_e2e",
    "--test",
    "cluster_grpc_e2e",
    "--test",
    "standalone_virtio",
    "--test",
    "coverage",
    "--test",
    "go_gc",
    "--test",
    "ebpf_declarative",
    "--test",
    "ebpf_aya",
    "--test",
    "cluster_parallel",
    "--test",
    "nested_kvm_x86",
]

SDK_ONLY_CARGO_ARGS = [
    "cargo",
    "test",
    "--locked",
    "--no-run",
    "--message-format=json-render-diagnostics",
    "-p",
    "falsim",
    "-p",
    "falsim-test",
    "--test",
    "rust_suite",
    "--test",
    "explore",
    "--test",
    "antithesis_e2e",
    "--test",
    "oci_compose_e2e",
    "--test",
    "explore_faults_e2e",
    "--test",
    "cluster_grpc_e2e",
]

FALSIM_BIN_CARGO_ARGS = [
    "cargo",
    "build",
    "--locked",
    "--profile",
    "iterate",
    "--message-format=json-render-diagnostics",
    "-p",
    "falsim",
    "--bin",
    "falsim",
]

FALSIM_BIN_TARGETS = {
    "falsim": (False, "bin", "falsim"),
}

ETCD_EXAMPLE_CARGO_ARGS = [
    "cargo",
    "test",
    "--locked",
    "--manifest-path",
    "examples/etcd-rust/Cargo.toml",
    "--no-run",
    "--message-format=json-render-diagnostics",
    "--test",
    "etcd",
]

ETCD_EXAMPLE_TARGETS = {
    "etcd_example": (True, "test", "etcd"),
}

# Maps logical binary name -> (profile.test, target.kind[0], target.name)
FULL_TARGETS = {
    "explore": (True, "test", "explore"),
    "antithesis_e2e": (True, "test", "antithesis_e2e"),
    "oci_compose_e2e": (True, "test", "oci_compose_e2e"),
    "explore_faults_e2e": (True, "test", "explore_faults_e2e"),
    "cluster_grpc_e2e": (True, "test", "cluster_grpc_e2e"),
    "rust_suite": (True, "test", "rust_suite"),
    "standalone_virtio": (True, "test", "standalone_virtio"),
    "coverage": (True, "test", "coverage"),
    "go_gc": (True, "test", "go_gc"),
    "ebpf_declarative": (True, "test", "ebpf_declarative"),
    "ebpf_aya": (True, "test", "ebpf_aya"),
    "cluster_parallel": (True, "test", "cluster_parallel"),
    "nested_kvm_x86": (True, "test", "nested_kvm_x86"),
    "falsim_vmm_lib": (True, "lib", "falsim_vmm"),
    "falsim_core_lib": (True, "lib", "falsim_core"),
}

SDK_ONLY_TARGETS = {
    "explore": (True, "test", "explore"),
    "antithesis_e2e": (True, "test", "antithesis_e2e"),
    "oci_compose_e2e": (True, "test", "oci_compose_e2e"),
    "explore_faults_e2e": (True, "test", "explore_faults_e2e"),
    "cluster_grpc_e2e": (True, "test", "cluster_grpc_e2e"),
    "rust_suite": (True, "test", "rust_suite"),
}

# Maps tarball name -> list of (logical name, archive member path)
# `target/debug/falsim` keeps the compile-time path baked into CARGO_BIN_EXE_falsim.
FULL_BUNDLES = {
    "vm-bins-core.tar": [
        ("standalone_virtio", ".ci-bins/standalone_virtio"),
        ("coverage", ".ci-bins/coverage"),
        ("go_gc", ".ci-bins/go_gc"),
        ("ebpf_declarative", ".ci-bins/ebpf_declarative"),
        ("ebpf_aya", ".ci-bins/ebpf_aya"),
    ],
    "vm-bins-cluster.tar": [
        ("cluster_parallel", ".ci-bins/cluster_parallel"),
    ],
    "vm-bins-sdk.tar": [
        ("falsim", "target/debug/falsim"),
        ("explore", ".ci-bins/explore"),
        ("antithesis_e2e", ".ci-bins/antithesis_e2e"),
        ("oci_compose_e2e", ".ci-bins/oci_compose_e2e"),
        ("explore_faults_e2e", ".ci-bins/explore_faults_e2e"),
        ("cluster_grpc_e2e", ".ci-bins/cluster_grpc_e2e"),
        ("rust_suite", ".ci-bins/rust_suite"),
        ("etcd_example", ".ci-bins/etcd_example"),
    ],
    "vm-bins-nested-kvm-x86.tar": [
        ("nested_kvm_x86", ".ci-bins/nested_kvm_x86"),
    ],
    "vm-bins-nested-libs.tar": [
        ("falsim_vmm_lib", ".ci-bins/falsim_vmm_lib"),
        ("falsim_core_lib", ".ci-bins/falsim_core_lib"),
    ],
}

SDK_ONLY_BUNDLES = {
    "vm-bins-sdk.tar": FULL_BUNDLES["vm-bins-sdk.tar"],
}


def build_and_collect(cargo_args, wanted, *, env=None):
    want_by_key = {spec: name for name, spec in wanted.items()}
    found = {}

    proc = subprocess.Popen(
        cargo_args,
        cwd=ROOT,
        env=env,
        stdout=subprocess.PIPE,
        stderr=sys.stderr,
        text=True,
    )
    assert proc.stdout is not None
    for line in proc.stdout:
        line = line.strip()
        if not line or not line.startswith("{"):
            continue
        msg = json.loads(line)
        if msg.get("reason") != "compiler-artifact":
            continue
        exe = msg.get("executable")
        if not exe:
            continue
        target = msg.get("target") or {}
        kinds = target.get("kind") or []
        if not kinds:
            continue
        profile = msg.get("profile") or {}
        key = (bool(profile.get("test")), kinds[0], target.get("name"))
        logical = want_by_key.get(key)
        if logical is not None:
            found[logical] = Path(exe)

    rc = proc.wait()
    if rc != 0:
        sys.exit(rc)

    missing = sorted(set(wanted) - set(found))
    if missing:
        print(f"error: missing expected cargo executables: {', '.join(missing)}", file=sys.stderr)
        sys.exit(1)

    return found


def pack_bundles(found, bundles):
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    for tar_name, entries in bundles.items():
        tar_path = OUT_DIR / tar_name
        with tarfile.open(tar_path, "w") as tf:
            for logical, arcname in entries:
                src = found[logical]
                if not src.is_file():
                    print(f"error: binary does not exist: {src}", file=sys.stderr)
                    sys.exit(1)
                info = tf.gettarinfo(src, arcname=arcname)
                info.mode = 0o755
                with src.open("rb") as fh:
                    tf.addfile(info, fh)
        size_mib = tar_path.stat().st_size / (1024 * 1024)
        print(f"staged {tar_path.relative_to(ROOT)} ({size_mib:.1f} MiB)")


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument(
        "--sdk-only",
        action="store_true",
        help="build and pack only the falsim CLI and SDK test binaries",
    )
    args = ap.parse_args()

    example_env = os.environ.copy()
    example_env.setdefault("CARGO_TARGET_DIR", str(ROOT / "target"))

    if args.sdk_only:
        found = build_and_collect(SDK_ONLY_CARGO_ARGS, SDK_ONLY_TARGETS)
        found.update(build_and_collect(FALSIM_BIN_CARGO_ARGS, FALSIM_BIN_TARGETS))
        found.update(
            build_and_collect(ETCD_EXAMPLE_CARGO_ARGS, ETCD_EXAMPLE_TARGETS, env=example_env)
        )
        pack_bundles(found, SDK_ONLY_BUNDLES)
    else:
        found = build_and_collect(FULL_CARGO_ARGS, FULL_TARGETS)
        found.update(build_and_collect(FALSIM_BIN_CARGO_ARGS, FALSIM_BIN_TARGETS))
        found.update(
            build_and_collect(ETCD_EXAMPLE_CARGO_ARGS, ETCD_EXAMPLE_TARGETS, env=example_env)
        )
        pack_bundles(found, FULL_BUNDLES)


if __name__ == "__main__":
    main()
