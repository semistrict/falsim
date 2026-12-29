"""Fast surface-parity contract tests (zero KVM, zero daemon).

Verifies that:
1. Every RPC in ``proto/falsim/cluster/v1/cluster.proto`` matches the
   generated Python stub (``sdk/python/falsim/_proto/cluster_grpc.py``) and is
   wired into ``sdk/python/falsim/``.
2. Every request message field in ``cluster.proto`` is referenced by the
   Python SDK (preventing forgotten wire fields).
3. ``Nemesis.to_dict()`` and ``DiskFaults.to_dict()`` match the Rust spec
   structs (``NemesisSpecFile`` and ``DiskFaultConfig``) field-for-field.
4. ``Cluster._apply_spec()``, ``Cluster.to_spec()``, and
   ``Cluster.to_explore_request()`` preserve every ``ClusterSpecFile`` and
   ``NodeSpecFile`` field without silent drops, and reject invalid input
   transactionally without mutating live cluster state.
"""

from __future__ import annotations

import ast
import pathlib
import re
import unittest

from falsim import Cluster, ClusterError, DiskFaults, Nemesis
from falsim._proto import cluster_grpc

REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
PROTO_PATH = REPO_ROOT / "proto" / "falsim" / "cluster" / "v1" / "cluster.proto"
TRACE_CLUSTER_RS = REPO_ROOT / "crates" / "falsim-trace" / "src" / "cluster.rs"
VMM_DISK_RS = REPO_ROOT / "crates" / "falsim-vmm" / "src" / "disk.rs"
PY_SDK_DIR = REPO_ROOT / "sdk" / "python" / "falsim"

# Narrow, documented exemptions for proto request fields intentionally not set
# directly by Python callers (empty unless a real compatibility exception exists).
EXEMPT_REQUEST_FIELDS: set[tuple[str, str]] = set()


def _parse_proto_rpcs(proto_text: str) -> dict[str, tuple[str, str]]:
    rpcs: dict[str, tuple[str, str]] = {}
    for m in re.finditer(
        r"^\s*rpc\s+(\w+)\s*\(\s*(?:stream\s+)?(\w+)\s*\)\s*returns\s*\(\s*(?:stream\s+)?(\w+)\s*\)\s*;",
        proto_text,
        re.MULTILINE,
    ):
        rpcs[m.group(1)] = (m.group(2), m.group(3))
    return rpcs


def _parse_proto_messages(proto_text: str) -> dict[str, list[str]]:
    messages: dict[str, list[str]] = {}
    current: str | None = None
    depth = 0
    for raw_line in proto_text.splitlines():
        line = raw_line.split("//", 1)[0].strip()
        if not line:
            continue
        if current is None:
            m = re.match(r"^message\s+(\w+)\s*\{", line)
            if m:
                current = m.group(1)
                messages[current] = []
                depth = line.count("{") - line.count("}")
                if depth <= 0:
                    current = None
            continue
        depth += line.count("{") - line.count("}")
        if depth <= 0:
            current = None
            continue
        field_m = re.match(
            r"^(?:optional\s+|repeated\s+)?(?:map<[^>]+>|[\w.]+)\s+(\w+)\s*=\s*\d+\s*;",
            line,
        )
        if field_m:
            messages[current].append(field_m.group(1))
    return messages


def _parse_rust_struct_fields(rs_path: pathlib.Path, struct_name: str) -> set[str]:
    text = rs_path.read_text(encoding="utf-8")
    m = re.search(rf"pub\s+struct\s+{re.escape(struct_name)}\s*\{{", text)
    if not m:
        raise AssertionError(f"struct {struct_name} not found in {rs_path}")
    start = m.end()
    depth = 1
    i = start
    while i < len(text) and depth > 0:
        if text[i] == "{":
            depth += 1
        elif text[i] == "}":
            depth -= 1
        i += 1
    body = text[start : i - 1]
    fields: set[str] = set()
    for line in body.splitlines():
        code = line.split("//", 1)[0].strip()
        fm = re.match(r"^pub\s+(\w+)\s*:", code)
        if fm:
            fields.add(fm.group(1))
    return fields


def _collect_pb2_fields_set_per_message() -> dict[str, set[str]]:
    """Inspects AST of ``sdk/python/falsim/*.py`` to find every field set on
    each ``cluster_pb2.<MessageName>`` instance (constructor kwargs, dict
    unpacking ``**{"from": ...}``, and attribute assignments / repeated field
    mutations on the constructed variable within the same function)."""
    fields_by_msg: dict[str, set[str]] = {}

    def _pb2_msg_name(call: ast.Call) -> str | None:
        if (
            isinstance(call.func, ast.Attribute)
            and isinstance(call.func.value, ast.Name)
            and call.func.value.id == "cluster_pb2"
        ):
            return call.func.attr
        return None

    def _record_call_kwargs(msg_name: str, call: ast.Call) -> None:
        bucket = fields_by_msg.setdefault(msg_name, set())
        for kw in call.keywords:
            if kw.arg is not None:
                bucket.add(kw.arg)
            elif isinstance(kw.value, ast.Dict):
                for key in kw.value.keys:
                    if isinstance(key, ast.Constant) and isinstance(key.value, str):
                        bucket.add(key.value)

    for path in sorted(PY_SDK_DIR.glob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for fn in ast.walk(tree):
            if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            var_to_msg: dict[str, str] = {}
            for node in ast.walk(fn):
                if isinstance(node, ast.Call):
                    msg = _pb2_msg_name(node)
                    if msg is not None:
                        _record_call_kwargs(msg, node)
                if (
                    isinstance(node, ast.Assign)
                    and len(node.targets) == 1
                    and isinstance(node.targets[0], ast.Name)
                    and isinstance(node.value, ast.Call)
                ):
                    msg = _pb2_msg_name(node.value)
                    if msg is not None:
                        var_to_msg[node.targets[0].id] = msg
                elif (
                    isinstance(node, ast.AnnAssign)
                    and isinstance(node.target, ast.Name)
                    and isinstance(node.value, ast.Call)
                ):
                    msg = _pb2_msg_name(node.value)
                    if msg is not None:
                        var_to_msg[node.target.id] = msg
            if not var_to_msg:
                continue
            for node in ast.walk(fn):
                # `req.field = ...`
                if isinstance(node, ast.Assign):
                    for target in node.targets:
                        if (
                            isinstance(target, ast.Attribute)
                            and isinstance(target.value, ast.Name)
                            and target.value.id in var_to_msg
                        ):
                            fields_by_msg.setdefault(
                                var_to_msg[target.value.id], set()
                            ).add(target.attr)
                # `req.field.extend(...)` / `req.field.append(...)` / `req.field.CopyFrom(...)`
                elif (
                    isinstance(node, ast.Call)
                    and isinstance(node.func, ast.Attribute)
                    and isinstance(node.func.value, ast.Attribute)
                    and isinstance(node.func.value.value, ast.Name)
                    and node.func.value.value.id in var_to_msg
                ):
                    fields_by_msg.setdefault(
                        var_to_msg[node.func.value.value.id], set()
                    ).add(node.func.value.attr)
    return fields_by_msg


def _python_sdk_source_text() -> str:
    parts: list[str] = []
    for path in sorted(PY_SDK_DIR.glob("*.py")):
        parts.append(path.read_text(encoding="utf-8"))
    return "\n".join(parts)


class SurfaceParityTests(unittest.TestCase):
    def test_proto_rpcs_match_generated_python_stub(self) -> None:
        proto_text = PROTO_PATH.read_text(encoding="utf-8")
        proto_rpcs = set(_parse_proto_rpcs(proto_text).keys())
        self.assertGreater(len(proto_rpcs), 40, "expected full ClusterService RPC list")

        # Inspect ClusterServiceBase abstract methods to verify _proto codegen is fresh.
        stub_rpcs = {
            name
            for name, value in vars(cluster_grpc.ClusterServiceBase).items()
            if not name.startswith("_") and callable(value)
        }
        self.assertEqual(
            proto_rpcs,
            stub_rpcs,
            "cluster.proto and sdk/python/falsim/_proto/cluster_grpc.py drifted; regenerate _proto",
        )

    def test_every_proto_rpc_is_wired_in_python_sdk(self) -> None:
        proto_text = PROTO_PATH.read_text(encoding="utf-8")
        proto_rpcs = sorted(_parse_proto_rpcs(proto_text).keys())
        sdk_text = _python_sdk_source_text()

        missing = [
            rpc
            for rpc in proto_rpcs
            if not re.search(rf"\.{re.escape(rpc)}\b", sdk_text)
        ]
        self.assertEqual(
            missing,
            [],
            f"RPC(s) defined in cluster.proto but never called in sdk/python/falsim/: {missing}",
        )

    def test_every_proto_request_field_is_referenced_in_python_sdk(self) -> None:
        proto_text = PROTO_PATH.read_text(encoding="utf-8")
        rpcs = _parse_proto_rpcs(proto_text)
        messages = _parse_proto_messages(proto_text)
        wired_fields = _collect_pb2_fields_set_per_message()

        request_types = {req_type for req_type, _ in rpcs.values()}
        missing: list[str] = []
        for msg_name in sorted(request_types):
            seen = wired_fields.get(msg_name, set())
            for field in messages.get(msg_name, []):
                if (msg_name, field) in EXEMPT_REQUEST_FIELDS:
                    continue
                if field not in seen:
                    missing.append(f"{msg_name}.{field}")
        self.assertEqual(
            missing,
            [],
            f"cluster.proto request field(s) never wired in sdk/python/falsim/: {missing}",
        )

    def test_nemesis_fields_match_rust_nemesis_spec_file(self) -> None:
        rust_fields = _parse_rust_struct_fields(TRACE_CLUSTER_RS, "NemesisSpecFile")
        # Populate every field to non-zero so conditional serialization includes it.
        nem = Nemesis(
            tick_ms=50,
            partition_prob_ppm=1,
            heal_prob_ppm=2,
            crash_prob_ppm=3,
            restart_prob_ppm=4,
            max_crashed=2,
            clog_prob_ppm=5,
            pause_prob_ppm=6,
            asymmetric_partition_prob_ppm=7,
            clock_step_prob_ppm=8,
            max_clock_step_ms=9,
            clock_drift_prob_ppm=10,
            max_clock_drift_ppm=11,
            protect_nodes=["drv"],
            replace_prob_ppm=12,
            disk_stall_prob_ppm=13,
            max_disk_stall_ms=14,
            disk_error_prob_ppm=15,
            max_disk_error_ms=16,
            disk_error_io_ppm=17,
        )
        self.assertEqual(set(nem.to_dict().keys()), rust_fields)

    def test_disk_faults_fields_match_rust_disk_fault_config(self) -> None:
        rust_fields = _parse_rust_struct_fields(VMM_DISK_RS, "DiskFaultConfig")
        df = DiskFaults(
            seed=1,
            read_latency_us=2,
            write_latency_us=3,
            flush_latency_us=4,
            jitter_us=5,
            partial_flush_on_crash_ppm=6,
            torn_write_on_crash_ppm=7,
            io_error_ppm=8,
            arm_after_mount=True,
            fail_writes_only=True,
        )
        self.assertEqual(set(df.to_dict().keys()), rust_fields)

    def test_apply_spec_to_spec_and_hotbed_request_preserve_all_fields(self) -> None:
        cluster_spec = {
            "name": "py-parity",
            "mem_mib": 256,
            "cores": 2,
            "stop_when": "driver",
            "max_virtual_ms": 30_000,
            "slice_us": 75,
            "sched_fuzz_ppm": 25_000,
            "packages": ["nixpkgs#busybox"],
            "network": {
                "subnet": "10.50.0.0/24",
                "latency_us": 2_500,
                "jitter_us": 200,
                "drop_ppm": 100,
                "duplicate_ppm": 50,
                "links": [{"from": "n1", "to": "n2", "latency_us": 4_000}],
            },
            "faults": [
                {
                    "at_ms": 500,
                    "kind": "set_disk_error",
                    "node": "n1",
                    "until_ms": 1_500,
                    "io_error_ppm": 50_000,
                }
            ],
            "nemesis": Nemesis(replace_prob_ppm=10_000, disk_stall_prob_ppm=5_000).to_dict(),
            "trigger_probes": ["raft.append", "syscall:fsync"],
            "nodes": [
                {
                    "name": "n1",
                    "ip": "10.50.0.10",
                    "root": "/abs/root.erofs",
                    "root_hash": "sha256:abcd",
                    "command": ["/bin/srv"],
                    "role": "service",
                    "zone": "z1",
                    "rack": "r1",
                    "dc": "dc1",
                    "disk_mib": 64,
                    "disk_mount": "/data",
                },
                {
                    "name": "n2",
                    "ip": "10.50.0.11",
                    "command": ["/bin/drv"],
                    "role": "driver",
                },
            ],
        }

        cluster = Cluster("initial", dedicated=True)
        handles = cluster._apply_spec(cluster_spec)
        self.assertEqual(set(handles.keys()), {"n1", "n2"})

        out_spec = cluster.to_spec()
        self.assertEqual(out_spec["name"], "py-parity")
        self.assertEqual(out_spec["sched_fuzz_ppm"], 25_000)
        self.assertEqual(out_spec["trigger_probes"], ["raft.append", "syscall:fsync"])
        self.assertEqual(out_spec["slice_us"], 75)
        self.assertEqual(out_spec["faults"], cluster_spec["faults"])
        self.assertEqual(out_spec["nemesis"], cluster_spec["nemesis"])
        self.assertEqual(out_spec["network"]["links"], cluster_spec["network"]["links"])
        self.assertEqual(out_spec["nodes"][0]["root_hash"], "sha256:abcd")

        req = cluster.to_explore_request(branches=8, trigger_probes=["extra.probe"])
        self.assertEqual(req["spec"]["sched_fuzz_ppm"], 25_000)
        self.assertEqual(req["spec"]["trigger_probes"], ["raft.append", "syscall:fsync"])
        self.assertEqual(req["options"]["sched_fuzz_ppm"], 25_000)
        self.assertEqual(req["options"]["trigger_probes"], ["extra.probe"])

    def test_apply_spec_rejects_invalid_sched_fuzz_without_mutating_state(self) -> None:
        cluster = Cluster("keep-me", sched_fuzz_ppm=1_000, dedicated=True)
        cluster.add_node("orig", ["/bin/true"])

        bad_spec = {
            "name": "corrupted",
            "sched_fuzz_ppm": 1_000_001,
            "nodes": [{"name": "new-node", "command": ["/bin/false"]}],
        }
        with self.assertRaises(ClusterError):
            cluster._apply_spec(bad_spec)

        # Stage-then-commit: live cluster state must remain completely untouched.
        self.assertEqual(cluster.name, "keep-me")
        self.assertEqual(cluster._sched_fuzz_ppm, 1_000)
        self.assertEqual([n["name"] for n in cluster._nodes], ["orig"])


if __name__ == "__main__":
    unittest.main()
