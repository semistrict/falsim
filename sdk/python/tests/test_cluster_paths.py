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

        pb2.ExploreRequest = _Msg
        pb2.PullImagesRequest = _Msg
        pb2.FromComposeRequest = _Msg
        pb2.ReplayReproducerRequest = _Msg
        pb2.MinimizeReproducerRequest = _Msg
        pb2.OpenInspectionRequest = _Msg
        pb2.ForwardSpecMsg = _Msg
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

        c = self.cluster_mod.Cluster.__new__(self.cluster_mod.Cluster)
        c.name = "demo"
        c._mem_mib = 256
        c._cores = 1
        c._stop_when = "all"
        c._max_virtual_ms = 5000
        c._slice_us = None
        c._seed = None
        c._epoch = None
        c._network = {}
        c._links = []
        c._faults = []
        c._nemesis = None
        c._packages = []
        c._nodes = []
        c._started = False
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


if __name__ == "__main__":
    unittest.main()
