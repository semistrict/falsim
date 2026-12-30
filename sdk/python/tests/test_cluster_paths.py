"""Tests that Cluster.explore resolves relative sites_from paths identically to
other host paths for local vs remote targets."""

import asyncio
import importlib
import json
import os
import sys
import types
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))


def _import_cluster():
    try:
        from falsim import cluster as mod

        return mod, None
    except ModuleNotFoundError:
        saved = {}
        stubs = {}

        proto_pkg = types.ModuleType("falsim._proto")
        pb2 = types.ModuleType("falsim._proto.cluster_pb2")

        class _Msg:
            def __init__(self, **kwargs):
                for k, v in kwargs.items():
                    setattr(self, k, v)

        pb2.StartRequest = _Msg
        pb2.SnapshotRequest = _Msg
        pb2.SaveSnapshotRequest = _Msg
        pb2.StartFromSnapshotRequest = _Msg
        pb2.ExploreRequest = _Msg
        pb2.PullImagesRequest = _Msg
        pb2.FromComposeRequest = _Msg
        pb2.ReplayReproducerRequest = _Msg
        pb2.MinimizeReproducerRequest = _Msg
        pb2.OpenInspectionRequest = _Msg
        pb2.ForwardSpecMsg = _Msg
        pb2.NodeRequest = _Msg
        proto_pkg.cluster_pb2 = pb2

        class _StubGrpc:
            def __init__(self, *args, **kwargs):
                self.is_local_target = True

        grpc_mod = types.ModuleType("falsim.grpc_client")
        grpc_mod.AsyncGrpcClient = _StubGrpc
        grpc_mod.TunnelReader = object
        grpc_mod.TunnelWriter = object

        stubs["falsim._proto"] = proto_pkg
        stubs["falsim._proto.cluster_pb2"] = pb2
        stubs["falsim.grpc_client"] = grpc_mod

        for name, mod in stubs.items():
            saved[name] = sys.modules.get(name)
            sys.modules[name] = mod

        for name in ("falsim.cluster", "falsim.node"):
            saved[name] = sys.modules.get(name)
            sys.modules.pop(name, None)

        cluster_mod = importlib.import_module("falsim.cluster")
        return cluster_mod, saved


class ExploreSitesFromPathTest(unittest.TestCase):
    def setUp(self) -> None:
        self.cluster_mod, self._saved = _import_cluster()
        if self._saved is not None:
            self.addCleanup(self._restore_modules)

    def _restore_modules(self) -> None:
        assert self._saved is not None
        for name, prev in self._saved.items():
            if prev is None:
                sys.modules.pop(name, None)
            else:
                sys.modules[name] = prev

    def test_direct_clusters_use_the_current_pytest_file(self) -> None:
        root = Path.cwd() / "suite"
        modules = {
            "pytest": types.ModuleType("pytest"),
            "falsim_sdk.pytest_plugin": SimpleNamespace(root_path=root),
        }
        with patch.dict(sys.modules, modules), patch.dict(os.environ):
            plugin = modules["falsim_sdk.pytest_plugin"]
            plugin.collecting_file = root / "test_import.py"
            imported = self.cluster_mod.Cluster(dedicated=True)
            self.assertEqual(imported.entry_point, str(plugin.collecting_file))
            plugin.collecting_file = None
            for filename in ("api/test_app.py", "db/test_app.py"):
                os.environ["PYTEST_CURRENT_TEST"] = f"{filename}::TestApp::test_read[a::b] (call)"
                cluster = self.cluster_mod.Cluster(dedicated=True)
                self.assertEqual(cluster.entry_point, str(root / filename))
            explicit = self.cluster_mod.Cluster(entry_point="runner.py", dedicated=True)
            self.assertEqual(explicit.entry_point, os.path.abspath("runner.py"))

    def test_subprocess_uses_its_script_even_with_inherited_pytest_env(self) -> None:
        script = os.path.abspath("runner.py")
        with patch.dict(sys.modules, {"__main__": SimpleNamespace(__file__=script)}), patch.dict(
            os.environ, PYTEST_CURRENT_TEST="tests/test_app.py::test_read (call)"
        ):
            sys.modules.pop("pytest", None)
            self.assertEqual(self.cluster_mod.Cluster(dedicated=True).entry_point, script)

    def test_snapshot_cache_uses_the_entry_point_and_no_export_path(self) -> None:
        requests = {}

        class Stub:
            async def Start(self, req):
                requests["start"] = json.loads(req.params_json)
                return SimpleNamespace(json=json.dumps({"cache_hit": False}))

            async def Snapshot(self, req):
                requests["snapshot"] = req
                return SimpleNamespace(snapshot="ready", tree_snapshot_id="42")

            async def SaveSnapshot(self, req):
                requests["save"] = req
                return SimpleNamespace(tree_snapshot_id="42")

        async def invoke(fn):
            return await fn(Stub())

        cluster = self.cluster_mod.Cluster(entry_point=Path("workloads") / "api.py", dedicated=True)
        cluster._grpc.invoke = invoke
        cluster.add_node("api", ["/bin/true"])
        self.assertEqual(cluster.node().name, "api")
        with self.assertRaises(ValueError):
            asyncio.run(cluster.start(clear_snapshot_cache=True))
        self.assertEqual(requests, {})
        result = asyncio.run(cluster.start(snapshot_cache_key="v1", clear_snapshot_cache=True))
        self.assertFalse(result["cache_hit"])
        self.assertEqual(requests["start"]["entry_point"], os.path.join(os.getcwd(), "workloads", "api.py"))
        self.assertEqual(requests["start"]["snapshot_cache_key"], "v1")
        self.assertTrue(requests["start"]["clear_snapshot_cache"])
        self.assertEqual(asyncio.run(cluster.snapshot("ready", cache_key="v1")), "ready")
        self.assertEqual(requests["snapshot"].cache_key, "v1")
        self.assertEqual(asyncio.run(cluster.persist_snapshot("ready")), "42")
        self.assertTrue(requests["save"].persist)
        self.assertFalse(getattr(requests["save"], "path", ""))
        with self.assertRaises(ValueError):
            asyncio.run(self.cluster_mod.Cluster.from_snapshot("out.snap", tree_snapshot_id="42"))

    def _run_explore_capture(
        self,
        is_local: bool,
        sites_from,
        *,
        minimize: bool = False,
        minimize_out=None,
        edge_buckets: str = "presence",
        sancov: str = "all",
        sancov_nodes=None,
        warm_cache: bool = True,
        sched_fuzz_ppm=None,
        corpus_in=None,
        corpus_out=None,
    ):
        captured = {}

        class _FakeStub:
            async def Explore(self, req):
                captured["params"] = json.loads(req.params_json)
                return SimpleNamespace(json=json.dumps({"ok": True}))

        class _FakeGrpc:
            def __init__(self, local: bool) -> None:
                self.is_local_target = local

            async def invoke(self, fn):
                return await fn(_FakeStub())

        c = self.cluster_mod.Cluster.__new__(self.cluster_mod.Cluster)
        c._grpc = _FakeGrpc(is_local)
        c._seed = 0
        c._epoch = None
        asyncio.run(
            c.explore(
                spec_path="cluster.json",
                sites_from=sites_from,
                minimize=minimize,
                minimize_out=minimize_out,
                edge_buckets=edge_buckets,
                sancov=sancov,
                sancov_nodes=sancov_nodes,
                warm_cache=warm_cache,
                sched_fuzz_ppm=sched_fuzz_ppm,
                corpus_in=corpus_in,
                corpus_out=corpus_out,
            )
        )
        return captured["params"]

    def test_local_target_resolves_relative_sites_from_against_cwd(self) -> None:
        params = self._run_explore_capture(
            True,
            ["build/quorum", Path("other/bin"), "/abs/path/bin"],
            minimize=True,
            minimize_out="out/repro.json",
        )
        cwd = os.getcwd()
        self.assertEqual(
            params["sites_from"],
            [
                os.path.join(cwd, "build/quorum"),
                os.path.join(cwd, "other/bin"),
                "/abs/path/bin",
            ],
        )
        self.assertEqual(params["entry_point"], os.path.join(cwd, "cluster.json"))
        self.assertTrue(params["minimize"])
        self.assertEqual(params["minimize_out"], os.path.join(cwd, "out/repro.json"))

    def test_remote_target_keeps_relative_sites_from_for_server_workdir(self) -> None:
        params = self._run_explore_capture(
            False,
            ["build/quorum", Path("other/bin"), "/abs/path/bin"],
            minimize=True,
            minimize_out=Path("out/repro.json"),
        )
        self.assertEqual(
            params["sites_from"],
            ["build/quorum", "other/bin", "/abs/path/bin"],
        )
        self.assertTrue(params["minimize"])
        self.assertEqual(params["minimize_out"], "out/repro.json")

    def test_explore_sancov_and_edge_bucket_params_and_validation(self) -> None:
        params = self._run_explore_capture(True, None)
        self.assertEqual(params["edge_buckets"], "presence")
        self.assertEqual(params["sancov"], "all")
        self.assertNotIn("sancov_nodes", params)

        params_svc = self._run_explore_capture(
            True, None, edge_buckets="afl", sancov="services"
        )
        self.assertEqual(params_svc["edge_buckets"], "afl")
        self.assertEqual(params_svc["sancov"], "services")

        params_nodes = self._run_explore_capture(
            True, None, sancov_nodes=["host-a", "host-b"]
        )
        self.assertEqual(params_nodes["sancov_nodes"], ["host-a", "host-b"])

        ClusterError = self.cluster_mod.ClusterError
        with self.assertRaises(ClusterError):
            self._run_explore_capture(True, None, edge_buckets="bogus")
        with self.assertRaises(ClusterError):
            self._run_explore_capture(True, None, sancov="bogus")
        with self.assertRaises(ClusterError):
            self._run_explore_capture(True, None, sancov="services", sancov_nodes=["host-a"])
        with self.assertRaises(ClusterError):
            self._run_explore_capture(True, None, sancov_nodes=[])
        with self.assertRaises(ClusterError):
            self._run_explore_capture(True, None, sancov_nodes="host-a")

    def test_explore_warm_cache_param(self) -> None:
        default_params = self._run_explore_capture(True, None)
        self.assertTrue(default_params["warm_cache"])

        disabled_params = self._run_explore_capture(True, None, warm_cache=False)
        self.assertFalse(disabled_params["warm_cache"])

    def test_sched_fuzz_ppm_spec_explore_and_validation(self) -> None:
        default_params = self._run_explore_capture(True, None)
        self.assertEqual(default_params["sched_fuzz_ppm"], 0)

        fuzzed_params = self._run_explore_capture(True, None, sched_fuzz_ppm=250000)
        self.assertEqual(fuzzed_params["sched_fuzz_ppm"], 250000)

        ClusterError = self.cluster_mod.ClusterError
        with self.assertRaises(ClusterError):
            self._run_explore_capture(True, None, sched_fuzz_ppm=-1)
        with self.assertRaises(ClusterError):
            self._run_explore_capture(True, None, sched_fuzz_ppm=1_000_001)

        c0 = self.cluster_mod.Cluster("default-cluster")
        c0.add_node("n0", command=["/bin/true"])
        self.assertNotIn("sched_fuzz_ppm", c0.to_spec())

        c1 = self.cluster_mod.Cluster("fuzzed-cluster", sched_fuzz_ppm=75000)
        c1.add_node("n0", command=["/bin/true"])
        self.assertEqual(c1.to_spec()["sched_fuzz_ppm"], 75000)
        req = c1.to_explore_request(branches=4)
        self.assertEqual(req["spec"]["sched_fuzz_ppm"], 75000)
        self.assertEqual(req["options"]["sched_fuzz_ppm"], 75000)
        req_override = c1.to_explore_request(branches=4, sched_fuzz_ppm=0)
        self.assertNotIn("sched_fuzz_ppm", req_override["spec"])
        self.assertEqual(req_override["options"]["sched_fuzz_ppm"], 0)
        req_override_nz = c1.to_explore_request(branches=4, sched_fuzz_ppm=125000)
        self.assertEqual(req_override_nz["spec"]["sched_fuzz_ppm"], 125000)
        self.assertEqual(req_override_nz["options"]["sched_fuzz_ppm"], 125000)

        with self.assertRaises(ValueError):
            self.cluster_mod.Cluster("bad-cluster", sched_fuzz_ppm=1_000_001)

    def test_explore_corpus_in_and_out_host_path_resolution(self) -> None:
        cwd = os.getcwd()
        local_params = self._run_explore_capture(
            True,
            None,
            corpus_in="state/corpus_in.json",
            corpus_out=Path("state/corpus_out.json"),
        )
        self.assertEqual(
            local_params["corpus_in"], os.path.join(cwd, "state/corpus_in.json")
        )
        self.assertEqual(
            local_params["corpus_out"], os.path.join(cwd, "state/corpus_out.json")
        )

        remote_params = self._run_explore_capture(
            False,
            None,
            corpus_in="state/corpus_in.json",
            corpus_out=Path("/abs/corpus_out.json"),
        )
        self.assertEqual(remote_params["corpus_in"], "state/corpus_in.json")
        self.assertEqual(remote_params["corpus_out"], "/abs/corpus_out.json")

    def test_oci_image_and_compose_host_path_resolution(self) -> None:
        cwd = os.getcwd()
        captured = {}

        class _FakeStub:
            async def RunSpec(self, req):
                captured["run_spec"] = (req.path, req.entry_point)
                return SimpleNamespace(json="{}")

            async def PullImages(self, req):
                captured["pull"] = (getattr(req, "spec_path", None), list(req.images))
                return SimpleNamespace(json=json.dumps({"images": []}))

            async def FromCompose(self, req):
                captured["from_compose"] = (req.path, getattr(req, "out_path", None))
                return SimpleNamespace(json=json.dumps({"spec": {}, "out_path": None}))

        class _FakeGrpc:
            def __init__(self, local: bool) -> None:
                self.is_local_target = local

            async def invoke(self, fn):
                return await fn(_FakeStub())

        for is_local in (True, False):
            c = self.cluster_mod.Cluster.__new__(self.cluster_mod.Cluster)
            c._grpc = _FakeGrpc(is_local)
            c._nodes = []
            c._started = False
            c.add_node("svc", image="oci-archive:./img.tar", entrypoint="/usr/bin/env python3 -u")
            c.add_node("hub", image="valkey/valkey:9.2")
            expected_archive = (
                f"oci-archive:{os.path.join(cwd, './img.tar')}"
                if is_local
                else "oci-archive:./img.tar"
            )
            self.assertEqual(c._nodes[0]["image"], expected_archive)
            self.assertEqual(c._nodes[0]["entrypoint"], ["/usr/bin/env", "python3", "-u"])
            self.assertEqual(c._nodes[0]["command"], [])
            self.assertEqual(c._nodes[1]["image"], "valkey/valkey:9.2")

            with self.assertRaises(ValueError):
                c.add_node("bad_mix", image="alpine:3.21", root="./r")
            with self.assertRaises(ValueError):
                c.add_node("bad_empty")

            asyncio.run(
                c.pull(
                    spec_path="docker-compose.yml",
                    images=["oci-dir:./layout", "alpine:3.21"],
                )
            )
            asyncio.run(c.from_compose("docker-compose.yml", output="out/cluster.json"))
            asyncio.run(c.run_spec(Path("out/cluster.json"), backend="local"))
            spec = os.path.join(cwd, "out/cluster.json") if is_local else "out/cluster.json"
            self.assertEqual(captured["run_spec"], (spec, spec))
            if is_local:
                self.assertEqual(
                    captured["pull"],
                    (
                        os.path.join(cwd, "docker-compose.yml"),
                        [f"oci-dir:{os.path.join(cwd, './layout')}", "alpine:3.21"],
                    ),
                )
                self.assertEqual(
                    captured["from_compose"],
                    (
                        os.path.join(cwd, "docker-compose.yml"),
                        os.path.join(cwd, "out/cluster.json"),
                    ),
                )
            else:
                self.assertEqual(
                    captured["pull"],
                    ("docker-compose.yml", ["oci-dir:./layout", "alpine:3.21"]),
                )
                self.assertEqual(
                    captured["from_compose"],
                    ("docker-compose.yml", "out/cluster.json"),
                )

    def test_add_node_file_modes_aliases_extra_hosts_and_explore_branches(self) -> None:
        captured: list = []

        class _StubGrpc:
            is_local_target = True

            async def invoke(self, fn):
                class _Stub:
                    async def Explore(self, req):
                        captured.append(json.loads(req.params_json))
                        return SimpleNamespace(json='{"total_branches":1,"passed":1,"failed":0}')

                return await fn(_Stub())

        c = self.cluster_mod.Cluster(
            "demo", dedicated=True, entry_point="demo.py", mem_mib=256, cores=1,
            stop_when="all", max_virtual_ms=5000,
        )
        c._grpc = _StubGrpc()
        c.add_node(
            "n1",
            ["/bin/sh"],
            image="alpine:3.21",
            files={
                "/etc/plain.conf": "a=1\n",
                "/app/run.sh": ("#!/bin/sh\necho ok\n", 0o755),
                "/app/secret.key": {"contents": "top", "mode": 0o600},
            },
            aliases=["leader.local", "n1.internal"],
            extra_hosts=["peer.ext:10.0.0.99"],
        )
        node = c._nodes[0]
        by_path = {f["path"]: f for f in node["files"]}
        self.assertNotIn("mode", by_path["/etc/plain.conf"])
        self.assertEqual(by_path["/app/run.sh"]["mode"], 0o755)
        self.assertEqual(by_path["/app/secret.key"]["mode"], 0o600)
        self.assertEqual(node["aliases"], ["leader.local", "n1.internal"])
        self.assertEqual(node["extra_hosts"], ["peer.ext:10.0.0.99"])

        asyncio.run(c.explore(time_budget_ms=5000))
        asyncio.run(c.explore(branches=12, time_budget_ms=5000))
        self.assertEqual(captured[0]["entry_point"], os.path.abspath("demo.py"))
        self.assertNotIn("branches", captured[0])
        self.assertEqual(captured[0]["time_budget_ms"], 5000)
        self.assertEqual(captured[1]["branches"], 12)

    def test_add_node_build_host_path_resolution_and_validation(self) -> None:
        cwd = os.getcwd()

        class _FakeGrpc:
            def __init__(self, local: bool) -> None:
                self.is_local_target = local

        for is_local in (True, False):
            c = self.cluster_mod.Cluster.__new__(self.cluster_mod.Cluster)
            c._grpc = _FakeGrpc(is_local)
            c._nodes = []
            c._started = False

            c.add_node("short", build="./examples/mylib")
            c.add_node(
                "full",
                image="my-app:dev",
                build={
                    "context": Path("./svc"),
                    "dockerfile": "Containerfile",
                    "target": "test",
                    "args": {"FOO": "bar", "N": 2},
                },
            )
            c.add_node(
                "list_args",
                build={"context": ".", "args": ["A=1", "B=two"]},
            )

            expected_short = (
                os.path.join(cwd, "./examples/mylib") if is_local else "./examples/mylib"
            )
            expected_full = os.path.join(cwd, "svc") if is_local else "svc"
            self.assertEqual(c._nodes[0]["build"], {"context": expected_short})
            self.assertEqual(
                c._nodes[1]["build"],
                {
                    "context": expected_full,
                    "dockerfile": "Containerfile",
                    "target": "test",
                    "args": {"FOO": "bar", "N": "2"},
                },
            )
            self.assertEqual(c._nodes[1]["image"], "my-app:dev")
            self.assertEqual(c._nodes[2]["build"]["args"], {"A": "1", "B": "two"})

            with self.assertRaises(ValueError):
                c.add_node("bad_root", build=".", root="./r")
            with self.assertRaises(ValueError):
                c.add_node("bad_prefix", build=".", image="oci-archive:./x.tar")
            with self.assertRaises(ValueError):
                c.add_node("bad_empty", build="")

    def test_load_compose_rebases_paths_and_is_transactional(self) -> None:
        cwd = os.getcwd()
        spec_to_return = {
            "name": "compose-demo",
            "mem_mib": 512,
            "cores": 2,
            "stop_when": "driver",
            "max_virtual_ms": 120000,
            "slice_us": 250,
            "packages": [],
            "network": {
                "subnet": "10.9.0.0/24",
                "latency_us": 500,
                "jitter_us": 100,
                "links": [{"from": "app", "to": "db", "latency_ms": 2}],
            },
            "faults": [],
            "nodes": [
                {
                    "name": "db",
                    "image": "postgres:18-alpine",
                    "role": "service",
                    "disk_image": "./db.ext4",
                },
                {
                    "name": "app",
                    "image": "oci-archive:./app.tar",
                    "build": {"context": "./ctx", "dockerfile": "Dockerfile"},
                    "root": "./rootfs.erofs",
                    "role": "driver",
                },
            ],
        }

        class _FakeStub:
            def __init__(self, payload):
                self._payload = payload

            async def FromCompose(self, req):
                return SimpleNamespace(json=json.dumps(self._payload))

        class _FakeGrpc:
            def __init__(self, local: bool, payload) -> None:
                self.is_local_target = local
                self._payload = payload

            async def invoke(self, fn):
                return await fn(_FakeStub(self._payload))

        for is_local in (True, False):
            c = self.cluster_mod.Cluster("initial")
            c._grpc = _FakeGrpc(is_local, {"spec": spec_to_return, "out_path": None})
            nodes = asyncio.run(c.load_compose("examples/stack/compose.yaml"))
            self.assertEqual(set(nodes.keys()), {"db", "app"})
            self.assertEqual(c.name, "compose-demo")
            self.assertEqual(c._mem_mib, 512)
            self.assertEqual(c._cores, 2)
            self.assertEqual(c._max_virtual_ms, 120000)
            self.assertEqual(c._slice_us, 250)
            self.assertEqual(c._network["subnet"], "10.9.0.0/24")
            self.assertEqual(c._network["latency_us"], 500)
            self.assertNotIn("latency_ms", c._network)
            self.assertEqual(c._links, [{"from": "app", "to": "db", "latency_ms": 2}])

            expected_base = (
                os.path.join(cwd, "examples/stack") if is_local else "examples/stack"
            )
            self.assertEqual(c._nodes[0]["image"], "postgres:18-alpine")
            self.assertEqual(
                c._nodes[0]["disk_image"], os.path.join(expected_base, "db.ext4")
            )
            self.assertEqual(
                c._nodes[1]["image"],
                f"oci-archive:{os.path.join(expected_base, 'app.tar')}",
            )
            self.assertEqual(
                c._nodes[1]["build"]["context"], os.path.join(expected_base, "ctx")
            )
            self.assertEqual(
                c._nodes[1]["root"], os.path.join(expected_base, "rootfs.erofs")
            )

            # Transactional failure: invalid spec leaves live cluster state untouched.
            c._grpc = _FakeGrpc(
                is_local,
                {"spec": {"name": "corrupt", "nodes": [{"name": ""}]}, "out_path": None},
            )
            with self.assertRaises(self.cluster_mod.ClusterError):
                asyncio.run(c.load_compose("examples/stack/compose.yaml"))
            self.assertEqual(c.name, "compose-demo")
            self.assertEqual(len(c._nodes), 2)

            # Pre-start node & network overrides.
            c.configure_node(
                "app",
                command=["python3", "-u", "/build/alt.py"],
                env={"FOO": "1", "BAR": "2"},
                display=True,
                display_width=800,
                display_height=600,
            )
            c.configure_node("app", env={"FOO": "updated"})
            self.assertEqual(c._nodes[1]["command"], ["python3", "-u", "/build/alt.py"])
            self.assertEqual(c._nodes[1]["env"], ["BAR=2", "FOO=updated"])
            self.assertTrue(c._nodes[1]["display"])
            self.assertEqual(c._nodes[1]["display_width"], 800)
            c.configure_node("app", display=False)
            self.assertFalse(c._nodes[1]["display"])
            self.assertNotIn("display_width", c._nodes[1])

            c.set_network(latency_ms=42, jitter_us=250)
            self.assertEqual(c._network["latency_ms"], 42)
            self.assertNotIn("latency_us", c._network)
            self.assertEqual(c._network["jitter_us"], 250)

            with self.assertRaises(self.cluster_mod.ClusterError):
                c.configure_node("missing", mem_mib=128)

            # Refuses load_compose / configure_node / set_network after start().
            c._started = True
            with self.assertRaises(self.cluster_mod.ClusterError):
                asyncio.run(c.load_compose("examples/stack/compose.yaml"))
            with self.assertRaises(self.cluster_mod.ClusterError):
                c.configure_node("app", mem_mib=256)
            with self.assertRaises(self.cluster_mod.ClusterError):
                c.set_network(latency_ms=10)

    def test_hotbed_backend_rejects_corpus_options_and_spec_defaults(self) -> None:
        import tempfile

        c = self.cluster_mod.Cluster.__new__(self.cluster_mod.Cluster)
        c._seed = 0
        c._epoch = None
        c._nodes = [{"name": "n0", "role": "service", "command": ["/bin/true"]}]
        c.name = "demo"
        c._mem_mib = 128
        c._cores = 1
        c._stop_when = "all"
        c._max_virtual_ms = 1000
        c._network = {}
        c._links = []
        c._packages = []
        c._slice_us = None
        c._faults = []
        c._nemesis = None

        with self.assertRaises(self.cluster_mod.ClusterError):
            asyncio.run(c.explore(backend="hotbed", corpus_in="in.json"))
        with self.assertRaises(self.cluster_mod.ClusterError):
            asyncio.run(c.explore(backend="hotbed", corpus_out="out.json"))

        with tempfile.TemporaryDirectory() as tmp:
            spec_path = Path(tmp) / "spec.json"
            spec_path.write_text(
                json.dumps(
                    {
                        "name": "demo",
                        "corpus_in": "prior.json",
                        "nodes": [{"name": "n0", "command": ["/bin/true"]}],
                    }
                ),
                encoding="utf-8",
            )
            with self.assertRaises(self.cluster_mod.ClusterError):
                asyncio.run(c.explore(spec_path=spec_path, backend="hotbed"))

    def test_replace_node_rpc_and_nemesis_replace_prob_ppm(self) -> None:
        from falsim.types import Nemesis

        # Legacy positional signature must keep max_crashed at index 5 and replace_prob_ppm at 0.
        nem_pos = Nemesis(100, 0, 0, 0, 0, 0)
        self.assertEqual(nem_pos.max_crashed, 0)
        self.assertEqual(nem_pos.replace_prob_ppm, 0)

        # Default Nemesis omits replace_prob_ppm so legacy specs remain unchanged.
        nem_default = Nemesis(crash_prob_ppm=50_000).to_dict()
        self.assertNotIn("replace_prob_ppm", nem_default)

        nem_replace = Nemesis(replace_prob_ppm=25_000, max_crashed=1).to_dict()
        self.assertEqual(nem_replace["replace_prob_ppm"], 25_000)

        seen: list[str] = []

        class _FakeStub:
            async def ReplaceNode(self, req):
                seen.append(req.node)
                return SimpleNamespace(
                    boot_count=2,
                    incarnation=1,
                    cluster_ns=123_000,
                    cluster_step=45,
                )

        class _FakeGrpc:
            is_local_target = True

            async def invoke(self, fn):
                return await fn(_FakeStub())

        c = self.cluster_mod.Cluster.__new__(self.cluster_mod.Cluster)
        c._grpc = _FakeGrpc()
        c._started = True

        res = asyncio.run(c.replace_node("host-a"))
        self.assertEqual(
            res,
            {
                "boot_count": 2,
                "incarnation": 1,
                "cluster_ns": 123_000,
                "cluster_step": 45,
            },
        )
        self.assertEqual(seen, ["host-a"])

        from falsim.node import NodeHandle

        h = NodeHandle(c, "host-b")
        res_h = asyncio.run(h.replace_node())
        self.assertEqual(res_h["incarnation"], 1)
        self.assertEqual(res_h["boot_count"], 2)
        self.assertEqual(seen, ["host-a", "host-b"])

    def test_heterogeneous_per_node_roots_preserve_uris_and_resolve_local_erofs(self) -> None:
        cwd = os.getcwd()

        class _FakeGrpc:
            is_local_target = True

        c = self.cluster_mod.Cluster.__new__(self.cluster_mod.Cluster)
        c._grpc = _FakeGrpc()
        c._nodes = []
        c._started = False

        c.add_node("host-a", ["/app/srv"], root="cladefs-snap://fsnap-v1", root_hash="h1")
        c.add_node("host-b", ["/app/srv"], root="./builds/v2.erofs")
        c.add_node("host-c", ["/app/srv"], root="nbd+unix:///run/hotbed/v3.nbd")

        self.assertEqual(c._nodes[0]["root"], "cladefs-snap://fsnap-v1")
        self.assertEqual(c._nodes[0]["root_hash"], "h1")
        self.assertEqual(c._nodes[1]["root"], os.path.join(cwd, "./builds/v2.erofs"))
        self.assertEqual(c._nodes[2]["root"], "nbd+unix:///run/hotbed/v3.nbd")


if __name__ == "__main__":
    unittest.main()
