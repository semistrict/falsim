"""Fast surface-parity contract tests (zero KVM, zero daemon).

Verifies that:
1. Every RPC, streaming mode, message, field name, field number, label, and
   type in ``proto/falsim/cluster/v1/cluster.proto`` matches the generated
   Python protobuf/grpclib bindings (``cluster_pb2`` and ``cluster_grpc``).
2. Every RPC and request message field in ``cluster.proto`` is wired into
   ``sdk/python/falsim/``.
3. ``Nemesis.to_dict()``, ``DiskFaults.to_dict()``, and
   ``BranchConfig.to_dict()`` match their Rust spec structs.
4. ``Cluster._apply_spec()``, ``Cluster.to_spec()``, and
   ``Cluster.to_explore_request()`` preserve every ``ClusterSpecFile`` field
   (including ``corpus_in`` / ``corpus_out``, ``sched_fuzz_ppm``, and
   ``trigger_probes``), fail closed on Hotbed when corpus paths are present,
   and reject invalid input transactionally without mutating live state.
5. ``Cluster.add_node()`` accepts ``PathLike`` Dockerfiles and validates
   custom ``os.PathLike`` values cleanly.
"""

from __future__ import annotations

import ast
import asyncio
import dataclasses
import inspect
import json
import os
import pathlib
import re
import unittest
from dataclasses import dataclass
from typing import Any

from google.protobuf.descriptor import FieldDescriptor
from google.protobuf.descriptor_pb2 import FileDescriptorProto

from falsim import BranchConfig, Cluster, ClusterError, DiskFaults, Nemesis, ebpf, types as falsim_types
from falsim._proto import cluster_grpc, cluster_pb2

REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
PROTO_PATH = REPO_ROOT / "proto" / "falsim" / "cluster" / "v1" / "cluster.proto"
ALLOWLIST_PATH = REPO_ROOT / "tools" / "check-rules-allowlist.json"
TRACE_CLUSTER_RS = REPO_ROOT / "crates" / "falsim-trace" / "src" / "cluster.rs"
VMM_DISK_RS = REPO_ROOT / "crates" / "falsim-vmm" / "src" / "disk.rs"
VMM_NET_RS = REPO_ROOT / "crates" / "falsim-vmm" / "src" / "net.rs"
PY_SDK_DIR = REPO_ROOT / "sdk" / "python" / "falsim"

# Narrow, documented exemptions for proto request fields intentionally not set
# directly by Python callers (empty unless a real compatibility exception exists).
EXEMPT_REQUEST_FIELDS: set[tuple[str, str]] = set()

# Rust BranchConfig fields that are currently internal to the exploration engine
# and not yet exposed on Python BranchConfig.to_dict(). Any new Rust field not
# listed here fails parity immediately.
BRANCH_CONFIG_RUST_ONLY_FIELDS: set[str] = {
    "nemesis",
    "link_overrides",
    "force_buggify",
    "faults",
    "delayed_faults",
}

PROTO_SCALAR_TO_FD_TYPE: dict[str, int] = {
    "double": FieldDescriptor.TYPE_DOUBLE,
    "float": FieldDescriptor.TYPE_FLOAT,
    "int64": FieldDescriptor.TYPE_INT64,
    "uint64": FieldDescriptor.TYPE_UINT64,
    "int32": FieldDescriptor.TYPE_INT32,
    "fixed64": FieldDescriptor.TYPE_FIXED64,
    "fixed32": FieldDescriptor.TYPE_FIXED32,
    "bool": FieldDescriptor.TYPE_BOOL,
    "string": FieldDescriptor.TYPE_STRING,
    "bytes": FieldDescriptor.TYPE_BYTES,
    "uint32": FieldDescriptor.TYPE_UINT32,
    "sfixed32": FieldDescriptor.TYPE_SFIXED32,
    "sfixed64": FieldDescriptor.TYPE_SFIXED64,
    "sint32": FieldDescriptor.TYPE_SINT32,
    "sint64": FieldDescriptor.TYPE_SINT64,
}


@dataclass(frozen=True)
class ProtoRpc:
    name: str
    req_type: str
    resp_type: str
    client_stream: bool
    server_stream: bool


@dataclass(frozen=True)
class ProtoField:
    name: str
    number: int
    proto_type: str
    label: str  # "singular", "optional", "repeated", "map"


@dataclass(frozen=True)
class ProtoMessage:
    fields: list[ProtoField]
    reserved_numbers: list[int]


def _strip_proto_comments(proto_text: str) -> str:
    text = re.sub(r"/\*.*?\*/", "", proto_text, flags=re.DOTALL)
    return "\n".join(line.split("//", 1)[0] for line in text.splitlines())


def _parse_proto_header(proto_text: str) -> tuple[str, str]:
    """Parses package name and service name from cluster.proto."""
    clean = _strip_proto_comments(proto_text)
    pkg_m = re.search(r"\bpackage\s+([\w.]+)\s*;", clean)
    svc_m = re.search(r"\bservice\s+(\w+)\s*\{", clean)
    if not pkg_m or not svc_m:
        raise AssertionError("cluster.proto must declare package and service")
    return pkg_m.group(1), svc_m.group(1)


def _parse_proto_rpcs(proto_text: str) -> dict[str, ProtoRpc]:
    clean = _strip_proto_comments(proto_text)
    rpcs: dict[str, ProtoRpc] = {}
    for m in re.finditer(
        r"\brpc\s+(\w+)\s*\(\s*(stream\s+)?(\w+)\s*\)\s*returns\s*\(\s*(stream\s+)?(\w+)\s*\)\s*;",
        clean,
    ):
        rpcs[m.group(1)] = ProtoRpc(
            name=m.group(1),
            req_type=m.group(3),
            resp_type=m.group(5),
            client_stream=bool(m.group(2)),
            server_stream=bool(m.group(4)),
        )
    return rpcs


def _parse_proto_messages(proto_text: str) -> dict[str, ProtoMessage]:
    """Parses all top-level proto3 messages fail-closed (including single-line
    bodies and field options `[...]`; raises AssertionError on unparsed
    constructs such as `oneof` or nested blocks so nothing is silently dropped)."""
    clean = _strip_proto_comments(proto_text)
    messages: dict[str, ProtoMessage] = {}
    for m in re.finditer(r"\bmessage\s+(\w+)\s*\{", clean):
        msg_name = m.group(1)
        start = m.end()
        depth = 1
        i = start
        while i < len(clean) and depth > 0:
            if clean[i] == "{":
                depth += 1
            elif clean[i] == "}":
                depth -= 1
            i += 1
        body = clean[start : i - 1]
        if "{" in body or "}" in body:
            raise AssertionError(
                f"message {msg_name} contains nested block (such as oneof or nested message/enum) "
                "that must be explicitly handled by the parity descriptor checker"
            )
        fields: list[ProtoField] = []
        reserved_numbers: list[int] = []
        for stmt in body.split(";"):
            stmt = stmt.strip()
            if not stmt:
                continue
            # Retired field numbers stay in the descriptor, outside the SDK request fields.
            if reserved := re.fullmatch(r"reserved\s+(\d+(?:\s*,\s*\d+)*)", stmt):
                reserved_numbers.extend(int(n) for n in reserved.group(1).split(","))
                continue
            # Allow trailing proto3 field options `[key = value, ...]`.
            map_m = re.match(
                r"^map\s*<\s*([\w.]+)\s*,\s*([\w.]+)\s*>\s+(\w+)\s*=\s*(\d+)(?:\s*\[[^\]]*\])?$",
                stmt,
            )
            if map_m:
                fields.append(
                    ProtoField(
                        name=map_m.group(3),
                        number=int(map_m.group(4)),
                        proto_type=f"map<{map_m.group(1)},{map_m.group(2)}>",
                        label="map",
                    )
                )
                continue
            field_m = re.match(
                r"^(optional|repeated)?\s*([\w.]+)\s+(\w+)\s*=\s*(\d+)(?:\s*\[[^\]]*\])?$",
                stmt,
            )
            if field_m:
                fields.append(
                    ProtoField(
                        name=field_m.group(3),
                        number=int(field_m.group(4)),
                        proto_type=field_m.group(2),
                        label=field_m.group(1) or "singular",
                    )
                )
                continue
            raise AssertionError(
                f"message {msg_name} has unparsed proto declaration {stmt!r}; "
                "update the parity parser rather than silently skipping it"
            )
        messages[msg_name] = ProtoMessage(fields=fields, reserved_numbers=reserved_numbers)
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
    def test_proto_service_and_messages_match_generated_python_descriptors(self) -> None:
        proto_text = PROTO_PATH.read_text(encoding="utf-8")
        proto_pkg, proto_svc = _parse_proto_header(proto_text)
        self.assertEqual(
            cluster_pb2.DESCRIPTOR.package,
            proto_pkg,
            "cluster.proto package and cluster_pb2.py drifted; regenerate _proto",
        )
        proto_rpcs = _parse_proto_rpcs(proto_text)
        self.assertGreater(len(proto_rpcs), 40, "expected full ClusterService RPC list")

        # Verify generated grpclib stub RPC names, full /pkg.Service/Method paths,
        # request/reply types, and streaming kinds.
        stub = cluster_grpc.ClusterServiceStub(None)  # type: ignore[arg-type] -- inspect stub descriptors without opening a channel
        stub_rpcs = {
            name: val for name, val in vars(stub).items() if not name.startswith("_")
        }
        self.assertEqual(set(proto_rpcs.keys()), set(stub_rpcs.keys()))
        for name, rpc in proto_rpcs.items():
            method = stub_rpcs[name]
            self.assertEqual(
                method.name,
                f"/{proto_pkg}.{proto_svc}/{name}",
                f"RPC {name} route path drifted (service or package renamed without regenerating _proto)",
            )
            self.assertEqual(method.request_type.__name__, rpc.req_type, f"RPC {name} req type drift")
            self.assertEqual(method.reply_type.__name__, rpc.resp_type, f"RPC {name} resp type drift")
            expected_cls = (
                "StreamStreamMethod"
                if (rpc.client_stream and rpc.server_stream)
                else "UnaryStreamMethod"
                if rpc.server_stream
                else "StreamUnaryMethod"
                if rpc.client_stream
                else "UnaryUnaryMethod"
            )
            self.assertEqual(
                type(method).__name__,
                expected_cls,
                f"RPC {name} streaming cardinality drift",
            )

        # Verify every message, field name, field number, cardinality, and type in cluster_pb2.
        proto_messages = _parse_proto_messages(proto_text)
        pb2_messages = cluster_pb2.DESCRIPTOR.message_types_by_name
        self.assertEqual(
            set(proto_messages.keys()),
            set(pb2_messages.keys()),
            "cluster.proto messages and cluster_pb2.py drifted; regenerate _proto",
        )
        descriptor = FileDescriptorProto.FromString(cluster_pb2.DESCRIPTOR.serialized_pb)
        by_name = {msg.name: msg for msg in descriptor.message_type}
        for msg_name, expected in proto_messages.items():
            # Protobuf stores reservations as half-open ranges.
            self.assertEqual(
                sorted((n, n + 1) for n in expected.reserved_numbers),
                sorted((r.start, r.end) for r in by_name[msg_name].reserved_range),
                f"{msg_name} reserved field numbers drifted; regenerate _proto",
            )
            expected_fields = expected.fields
            desc = pb2_messages[msg_name]
            actual_fields = {f.name: f for f in desc.fields}
            self.assertEqual(
                [f.name for f in expected_fields],
                [f.name for f in desc.fields],
                f"{msg_name} field list drifted; regenerate _proto",
            )
            for pf in expected_fields:
                fd = actual_fields[pf.name]
                self.assertEqual(
                    fd.number,
                    pf.number,
                    f"{msg_name}.{pf.name} field tag drifted ({fd.number} != {pf.number})",
                )
                if pf.label == "map":
                    self.assertEqual(fd.type, FieldDescriptor.TYPE_MESSAGE)
                    self.assertTrue(
                        fd.message_type.GetOptions().map_entry,
                        f"{msg_name}.{pf.name} expected map entry",
                    )
                    k_type, v_type = pf.proto_type[4:-1].split(",")
                    self.assertEqual(
                        fd.message_type.fields_by_name["key"].type,
                        PROTO_SCALAR_TO_FD_TYPE[k_type],
                    )
                    self.assertEqual(
                        fd.message_type.fields_by_name["value"].type,
                        PROTO_SCALAR_TO_FD_TYPE[v_type],
                    )
                else:
                    self.assertEqual(
                        fd.is_repeated,
                        pf.label == "repeated",
                        f"{msg_name}.{pf.name} repeated cardinality drifted",
                    )
                    if pf.proto_type in PROTO_SCALAR_TO_FD_TYPE:
                        self.assertEqual(
                            fd.type,
                            PROTO_SCALAR_TO_FD_TYPE[pf.proto_type],
                            f"{msg_name}.{pf.name} scalar type drifted",
                        )
                        if pf.label != "repeated":
                            self.assertEqual(
                                fd.has_presence,
                                pf.label == "optional",
                                f"{msg_name}.{pf.name} optional presence drifted",
                            )
                    else:
                        self.assertEqual(fd.type, FieldDescriptor.TYPE_MESSAGE)
                        self.assertEqual(fd.message_type.name, pf.proto_type)

    def test_proto_parser_handles_inline_fields_options_and_rejects_oneof(self) -> None:
        parsed = _parse_proto_messages(
            "message InlineReq { reserved 2, 5; string forgotten = 1 [deprecated = true]; }"
        )
        self.assertEqual(
            parsed["InlineReq"].fields,
            [ProtoField(name="forgotten", number=1, proto_type="string", label="singular")],
        )
        self.assertEqual(parsed["InlineReq"].reserved_numbers, [2, 5])
        with self.assertRaises(AssertionError):
            _parse_proto_messages("message Invalid { reserved 2 unexpected; }")
        with self.assertRaises(AssertionError):
            _parse_proto_messages(
                "message WithOneof { oneof kind { string extra = 1; } }"
            )
        pkg, svc = _parse_proto_header("package falsim.cluster.v1; service OtherService {}")
        self.assertEqual((pkg, svc), ("falsim.cluster.v1", "OtherService"))

    def test_public_dataclasses_runtime_init_signatures_match_frozen_prefixes(self) -> None:
        allow = json.loads(ALLOWLIST_PATH.read_text(encoding="utf-8"))
        legacy_map: dict[str, list[str]] = allow.get("legacy_positional_dataclasses", {})
        for attr_name, obj in vars(falsim_types).items():
            if attr_name.startswith("_") or not isinstance(obj, type):
                continue
            if not dataclasses.is_dataclass(obj) or obj.__module__ != falsim_types.__name__:
                continue
            sig = inspect.signature(obj.__init__)
            pos_params = [
                p.name
                for p in list(sig.parameters.values())[1:]
                if p.kind in (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD)
            ]
            key = f"sdk/python/falsim/types.py:{attr_name}"
            if key in legacy_map:
                self.assertEqual(
                    pos_params[: len(legacy_map[key])],
                    legacy_map[key],
                    f"{attr_name} runtime positional __init__ signature shifted",
                )
            else:
                self.assertEqual(
                    pos_params,
                    [],
                    f"new public dataclass {attr_name} must be keyword-only",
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

        request_types = {rpc.req_type for rpc in rpcs.values()}
        missing: list[str] = []
        for msg_name in sorted(request_types):
            seen = wired_fields.get(msg_name, set())
            for field in messages[msg_name].fields:
                if (msg_name, field.name) in EXEMPT_REQUEST_FIELDS:
                    continue
                if field.name not in seen:
                    missing.append(f"{msg_name}.{field.name}")
        self.assertEqual(
            missing,
            [],
            f"cluster.proto request field(s) never wired in sdk/python/falsim/: {missing}",
        )

    def test_nemesis_fields_match_rust_nemesis_spec_file(self) -> None:
        rust_fields = _parse_rust_struct_fields(TRACE_CLUSTER_RS, "NemesisSpecFile")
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

    def test_branch_config_fields_match_rust_branch_config(self) -> None:
        rust_fields = _parse_rust_struct_fields(VMM_NET_RS, "BranchConfig")
        bc = BranchConfig(
            seed=7,
            schedule=11,
            fault_window_from_ms=10,
            fault_window_until_ms=200,
            jitter_ns=5_000,
            buggify_enabled=True,
            disk_faults=DiskFaults(seed=1, io_error_ppm=100),
        )
        self.assertEqual(
            set(bc.to_dict().keys()) | BRANCH_CONFIG_RUST_ONLY_FIELDS,
            rust_fields,
        )

    def test_apply_spec_to_spec_and_hotbed_request_preserve_all_cluster_spec_fields(self) -> None:
        rust_cluster_fields = _parse_rust_struct_fields(TRACE_CLUSTER_RS, "ClusterSpecFile")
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
                    "after_signal": "commit",
                    "kind": "set_disk_error",
                    "node": "n1",
                    "until_ms": 1_500,
                    "io_error_ppm": 50_000,
                },
                {
                    "at_ms": 0,
                    "after_probe": "handoff_accepted",
                    "kind": "asymmetric_partition",
                    "blocked": [["n2", "n1"]],
                },
            ],
            "nemesis": Nemesis(replace_prob_ppm=10_000, disk_stall_prob_ppm=5_000).to_dict(),
            "corpus_in": "corpus/in.json",
            "corpus_out": "corpus/out.json",
            "trigger_probes": ["raft.append", "syscall:fsync"],
            "ebpf": [
                ebpf.program(
                    [ebpf.fentry("ksys_sync", [ebpf.probe("ebpf_parity_sync")])],
                    name="cluster-sync",
                )
            ],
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
                    "ebpf": [
                        ebpf.program(
                            [
                                ebpf.fexit(
                                    "ext4_buffered_write_iter",
                                    [ebpf.probe("ebpf_write")],
                                    when=ebpf.all_of(
                                        ebpf.proc_eq("srv"),
                                        ebpf.gt(ebpf.retval(), 0),
                                    ),
                                )
                            ],
                            name="node-write",
                            track_proc="srv",
                        ),
                        ebpf.ebpf_object(
                            b"\x7fELF\x02\x01\x01\x00",
                            name="raw-obj",
                            track_proc="srv",
                        ),
                        ebpf.rust_source(
                            "mod guard {}",
                            name="aya-guard",
                            track_proc="srv",
                        ),
                    ],
                },
                {
                    "name": "n2",
                    "ip": "10.50.0.11",
                    "command": ["/bin/drv"],
                    "role": "driver",
                },
            ],
        }
        self.assertEqual(set(cluster_spec.keys()), rust_cluster_fields)

        cluster = Cluster("initial", dedicated=True)
        handles = cluster._apply_spec(cluster_spec, base_dir="/specs")
        self.assertEqual(set(handles.keys()), {"n1", "n2"})

        expected_spec = dict(cluster_spec)
        expected_spec["corpus_in"] = "/specs/corpus/in.json"
        expected_spec["corpus_out"] = "/specs/corpus/out.json"
        out_spec = cluster.to_spec()
        self.assertEqual(out_spec, expected_spec)

        # Hotbed request payload includes rebased corpus paths, and explore()
        # with backend='hotbed' fails closed before dispatching.
        req = cluster.to_explore_request(branches=8, trigger_probes=["extra.probe"])
        self.assertEqual(req["spec"], expected_spec)
        self.assertEqual(req["options"]["sched_fuzz_ppm"], 25_000)
        self.assertEqual(req["options"]["trigger_probes"], ["extra.probe"])

        with self.assertRaisesRegex(ClusterError, "corpus_in and corpus_out"):
            asyncio.run(
                cluster.explore(
                    branches=4,
                    backend="hotbed",
                    hotbed_url="http://127.0.0.1:1",
                )
            )

        # Local explore() forwards spec corpus defaults and honors explicit overrides.
        captured: list[dict[str, Any]] = []

        class _FakeGrpc:
            is_local_target = True

            async def invoke(self, fn: Any) -> Any:
                class _Stub:
                    def Explore(self, req_pb: Any) -> Any:  # noqa: N802 -- matches gRPC RPC method name
                        captured.append(json.loads(req_pb.params_json))

                        class _Resp:
                            json = '{"ok": true}'

                        return _Resp()

                return fn(_Stub())

        cluster._grpc = _FakeGrpc()  # type: ignore[assignment] -- stub gRPC transport for unit test
        asyncio.run(cluster.explore(branches=2))
        self.assertEqual(captured[-1]["spec_corpus_in"], "/specs/corpus/in.json")
        self.assertEqual(captured[-1]["spec_corpus_out"], "/specs/corpus/out.json")
        self.assertNotIn("corpus_in", captured[-1])
        self.assertNotIn("corpus_out", captured[-1])

        # Flat mode keeps spec corpus paths on spec_corpus_in (not explicit corpus_in)
        # so Rust ignores spec defaults in flat mode instead of erroring.
        asyncio.run(cluster.explore(mode="flat", branches=2))
        self.assertEqual(captured[-1]["spec_corpus_in"], "/specs/corpus/in.json")
        self.assertNotIn("corpus_in", captured[-1])

        asyncio.run(
            cluster.explore(
                branches=2,
                corpus_in="/override/in.json",
                corpus_out="/override/out.json",
            )
        )
        self.assertEqual(captured[-1]["corpus_in"], "/override/in.json")
        self.assertEqual(captured[-1]["corpus_out"], "/override/out.json")

        # Reloading a second spec without corpus/sched_fuzz/trigger_probes clears prior spec values.
        second_spec = {
            "name": "second-topology",
            "nodes": [{"name": "b", "command": ["/bin/true"]}],
        }
        cluster._apply_spec(second_spec, base_dir="/other")
        reloaded = cluster.to_spec()
        self.assertNotIn("corpus_in", reloaded)
        self.assertNotIn("corpus_out", reloaded)
        self.assertNotIn("sched_fuzz_ppm", reloaded)
        self.assertNotIn("trigger_probes", reloaded)
        self.assertNotIn("ebpf", reloaded)

    def test_source_mount_paths_and_access(self) -> None:
        cluster = Cluster()
        cluster.add_node("app", ["true"], mounts=[
            {"source": pathlib.Path("src"), "target": "/app", "read_only": True}
        ])
        mount = cluster.to_spec()["nodes"][0]["mounts"][0]
        self.assertEqual(mount["source"], str(pathlib.Path("src").absolute()))
        self.assertTrue(mount["read_only"])
        cluster._apply_spec({"nodes": [{"name": "app", "command": ["true"], "mounts": [
            {"source": "lib", "target": "/app", "read_only": False}
        ]}]}, base_dir="/project")
        self.assertEqual(cluster.to_spec()["nodes"][0]["mounts"], [
            {"source": "/project/lib", "target": "/app", "read_only": False}
        ])
        with self.assertRaises(ClusterError):
            cluster.add_node("bad", ["true"], mounts=[{"source": "src", "target": "/app", "ro": True}])

    def test_apply_spec_rejects_invalid_sched_fuzz_without_mutating_state(self) -> None:
        cluster = Cluster("keep-me", sched_fuzz_ppm=1_000, dedicated=True)
        cluster.add_node("orig", ["/bin/true"])

        bad_spec = {
            "name": "corrupted",
            "sched_fuzz_ppm": 1_000_001,
            "corpus_in": "/bad/in.json",
            "nodes": [{"name": "new-node", "command": ["/bin/false"]}],
        }
        with self.assertRaises(ClusterError):
            cluster._apply_spec(bad_spec)

        # Stage-then-commit: live cluster state must remain completely untouched.
        self.assertEqual(cluster.name, "keep-me")
        self.assertEqual(cluster._sched_fuzz_ppm, 1_000)
        self.assertIsNone(cluster._corpus_in)
        self.assertEqual([n["name"] for n in cluster._nodes], ["orig"])

    def test_add_node_build_accepts_pathlike_dockerfile_and_rejects_empty_pathlike(self) -> None:
        class _EmptyPathLike(os.PathLike[str]):
            def __fspath__(self) -> str:
                return ""

            def __str__(self) -> str:
                return "non-empty-str"

        cluster = Cluster("build-paths", dedicated=True)
        cluster.add_node(
            "svc",
            build={
                "context": pathlib.Path("."),
                "dockerfile": pathlib.Path("Dockerfile.alt"),
            },
        )
        self.assertEqual(cluster._nodes[0]["build"]["dockerfile"], "Dockerfile.alt")

        with self.assertRaises(ValueError):
            cluster.add_node("bad-ctx", build=_EmptyPathLike())
        with self.assertRaises(ValueError):
            cluster.add_node("bad-dict-ctx", build={"context": _EmptyPathLike()})
        with self.assertRaises(ValueError):
            cluster.add_node(
                "bad-df",
                build={"context": ".", "dockerfile": _EmptyPathLike()},
            )


if __name__ == "__main__":
    unittest.main()
