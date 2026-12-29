"""Async interactive controller for a deterministic multi-node Falsim cluster."""

from __future__ import annotations

import asyncio
from datetime import timedelta
import json
import os
import re
import shlex
from typing import (
    Any,
    Awaitable,
    Callable,
    Dict,
    Iterable,
    List,
    Optional,
    Sequence,
    Tuple,
    TypeVar,
    Union,
)

from . import hid
from ._proto import cluster_pb2
from .ebpf import EbpfInput, normalize_ebpf_specs
from .grpc_client import (
    AsyncGrpcClient,
    TunnelReader,
    TunnelWriter,
)
from .hotbed import (
    HotbedBackend,
    collect_known_probes,
    estimate_hotbed_mem_bytes,
    normalize_hotbed_overrides,
    resolve_backend,
)
from .node import NodeHandle
from .types import (
    BranchConfig,
    ClusterError,
    DeadlockError,
    DiskFaults,
    Nemesis,
    ProbeEvent,
    SignalEvent,
)

T = TypeVar("T")
R = TypeVar("R")

_DURATION_PART_RE = re.compile(r"(\d+)([smhdwSMHDW])")
_DURATION_UNITS = {
    "s": 1,
    "m": 60,
    "h": 3600,
    "d": 86_400,
    "w": 7 * 86_400,
}


def _parse_duration_secs(value: Union[str, int, float, timedelta]) -> int:
    if isinstance(value, timedelta):
        secs = int(value.total_seconds())
        if secs <= 0:
            raise ValueError("older_than must be greater than zero")
        return secs
    if isinstance(value, bool):
        raise ValueError("older_than must be a duration string, number of seconds, or timedelta")
    if isinstance(value, (int, float)):
        secs = int(value)
        if secs <= 0:
            raise ValueError("older_than must be greater than zero")
        return secs
    s = str(value).strip()
    if not s:
        raise ValueError("older_than duration cannot be empty")
    pos = 0
    total = 0
    for match in _DURATION_PART_RE.finditer(s):
        if match.start() != pos:
            raise ValueError(f"invalid duration {value!r} (examples: '30m', '24h', '7d', '2w')")
        total += int(match.group(1)) * _DURATION_UNITS[match.group(2).lower()]
        pos = match.end()
    if pos != len(s) or total <= 0:
        raise ValueError(f"invalid duration {value!r} (examples: '30m', '24h', '7d', '2w')")
    return total


def _normalize_forward_spec(
    item: Union[Tuple[str, int], Tuple[str, int, int], Dict[str, Any]],
) -> cluster_pb2.ForwardSpecMsg:
    if isinstance(item, dict):
        return cluster_pb2.ForwardSpecMsg(
            node=str(item["node"]),
            guest_port=int(item["guest_port"]),
            host_port=int(item.get("host_port", 0)),
        )
    if len(item) == 2:
        node, guest_port = item
        return cluster_pb2.ForwardSpecMsg(
            node=str(node), guest_port=int(guest_port), host_port=0
        )
    if len(item) == 3:
        node, guest_port, host_port = item
        return cluster_pb2.ForwardSpecMsg(
            node=str(node), guest_port=int(guest_port), host_port=int(host_port)
        )
    raise ValueError(f"invalid forward spec: {item!r}")


def _bound_forward_to_dict(f: cluster_pb2.BoundForwardMsg) -> Dict[str, Any]:
    return {
        "node": f.node,
        "guest_ip": f.guest_ip,
        "guest_port": int(f.guest_port),
        "host": f.host,
        "host_port": int(f.host_port),
        "url": f.url,
    }


async def _pipe_tcp_to_tunnel(
    tcp_reader: asyncio.StreamReader, tunnel_writer: TunnelWriter
) -> None:
    try:
        while True:
            data = await tcp_reader.read(32768)
            if not data:
                break
            tunnel_writer.write(data)
            await tunnel_writer.drain()
    except Exception:
        pass
    finally:
        await tunnel_writer._flush_eof()


async def _pipe_tunnel_to_tcp(
    tunnel_reader: TunnelReader, tcp_writer: asyncio.StreamWriter
) -> None:
    try:
        while True:
            data = await tunnel_reader.read(32768)
            if not data:
                break
            tcp_writer.write(data)
            await tcp_writer.drain()
    except Exception:
        pass
    finally:
        try:
            if tcp_writer.can_write_eof():
                tcp_writer.write_eof()
        except Exception:
            pass
        try:
            tcp_writer.close()
        except Exception:
            pass


class LocalTcpProxy:
    """Ephemeral local TCP listener backed by :meth:`ClusterInspection.open_connection`.

    Useful when handing an endpoint URL or ``(host, port)`` to external tools
    that require a TCP address (such as Playwright ``connect_over_cdp``,
    ``ssh -p``, ``psql``, or ``curl``) while still transporting every byte
    over the gRPC ``Tunnel`` bidi stream.
    """

    def __init__(
        self,
        inspection: "ClusterInspection",
        node: str,
        guest_port: int,
        *,
        host: str = "127.0.0.1",
        port: int = 0,
        scheme: str = "http",
    ) -> None:
        self._inspection = inspection
        self._node = node
        self._guest_port = int(guest_port)
        self._bind_host = host
        self._bind_port = int(port)
        self._scheme = scheme
        self._server: Optional[asyncio.AbstractServer] = None
        self._tasks: List[asyncio.Task[Any]] = []
        self.host: str = host
        self.port: int = int(port)
        self.url: str = ""

    async def _handle_client(
        self, tcp_reader: asyncio.StreamReader, tcp_writer: asyncio.StreamWriter
    ) -> None:
        try:
            t_reader, t_writer = await self._inspection.open_connection(
                self._node, self._guest_port
            )
        except Exception:
            tcp_writer.close()
            return
        try:
            await asyncio.gather(
                _pipe_tcp_to_tunnel(tcp_reader, t_writer),
                _pipe_tunnel_to_tcp(t_reader, tcp_writer),
                return_exceptions=True,
            )
        finally:
            t_writer.close()
            await t_writer.wait_closed()
            try:
                tcp_writer.close()
                await tcp_writer.wait_closed()
            except Exception:
                pass

    async def __aenter__(self) -> "LocalTcpProxy":
        def _on_conn(
            r: asyncio.StreamReader, w: asyncio.StreamWriter
        ) -> None:
            task = asyncio.create_task(self._handle_client(r, w))
            self._tasks.append(task)
            task.add_done_callback(
                lambda t: self._tasks.remove(t) if t in self._tasks else None
            )

        self._server = await asyncio.start_server(
            _on_conn, self._bind_host, self._bind_port
        )
        assert self._server.sockets
        sockname = self._server.sockets[0].getsockname()
        self.host = str(sockname[0])
        self.port = int(sockname[1])
        self.url = f"{self._scheme}://{self.host}:{self.port}"
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        await self.close()

    async def close(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
            self._server = None
        for task in list(self._tasks):
            task.cancel()
        if self._tasks:
            await asyncio.gather(*self._tasks, return_exceptions=True)
            self._tasks.clear()


_URI_SCHEME_PREFIXES = (
    "nbd+unix://",
    "cladefs-snap://",
    "http://",
    "https://",
)


def _is_uri_ref(raw: str) -> bool:
    return raw.startswith(_URI_SCHEME_PREFIXES)


def _prefix_cwd(path: str) -> str:
    """Makes a relative host path absolute relative to caller cwd WITHOUT
    lexically collapsing `..`, preserving OS symlink traversal semantics."""
    if _is_uri_ref(path) or os.path.isabs(path):
        return path
    return os.path.join(os.getcwd(), path)


def _rebase_relative_path(raw: str, base_dir: str) -> str:
    """Rebases a relative path against ``base_dir`` without collapsing ``..``."""
    if (
        not base_dir
        or not raw
        or _is_uri_ref(raw)
        or os.path.isabs(raw)
        or raw.startswith("~")
    ):
        return raw
    if raw == ".":
        return base_dir
    if raw.startswith("./"):
        return os.path.join(base_dir, raw[2:])
    return os.path.join(base_dir, raw)


def _rebase_oci_image_ref(ref: str, base_dir: str) -> str:
    for prefix in ("oci-archive:", "docker-archive:", "oci-dir:"):
        if ref.startswith(prefix):
            rest = ref[len(prefix) :]
            if rest:
                return f"{prefix}{_rebase_relative_path(rest, base_dir)}"
            return ref
    return ref


def _resolve_local_cluster_selector(selector: str, is_local: bool) -> str:
    """Resolves filesystem-path cluster selectors against caller cwd for local
    daemons while preserving symbolic run IDs and names (including names
    containing '/' such as 'nightly/network')."""
    if not is_local or not selector or os.path.isabs(selector):
        return selector
    if os.path.isfile(os.path.join(selector, "cluster.json")):
        return _prefix_cwd(selector)
    return selector


class ClusterInspection:
    """Async context manager holding a read-only historical inspection fork
    with zero-port gRPC bidirectional TCP streams (and optional host TCP forwards)."""

    def __init__(
        self,
        *,
        cluster: Optional[str],
        at_ms: int = 0,
        forward: Sequence[
            Union[Tuple[str, int], Tuple[str, int, int], Dict[str, Any]]
        ] = (),
        bind: str = "127.0.0.1",
        keep_alive: bool = False,
        grpc_client: Optional[AsyncGrpcClient] = None,
        falsim_bin: Optional[str] = None,
        target: Optional[str] = None,
        socket_path: Optional[str] = None,
        dedicated: bool = False,
        backend: Optional[str] = None,
        hotbed_url: Optional[str] = None,
    ) -> None:
        self._cluster_ref = cluster
        self._specs = [_normalize_forward_spec(f) for f in forward]
        self._at_ms_req = int(at_ms)
        self._bind = bind
        self._keep_alive = bool(keep_alive)
        self._owns_client = grpc_client is None
        if dedicated:
            resolved_target = None
            resolved_socket = None
        else:
            resolved_target = target or os.environ.get("FALSIM_GRPC_TARGET")
            resolved_socket = (
                "auto"
                if socket_path == "auto"
                else (socket_path or os.environ.get("FALSIM_CLUSTER_SOCK"))
            )
        self._grpc = grpc_client or AsyncGrpcClient(
            falsim_bin=falsim_bin,
            target=resolved_target,
            socket_path=resolved_socket,
        )
        self._cluster_ref = (
            _resolve_local_cluster_selector(cluster, self._grpc.is_local_target)
            if cluster is not None
            else None
        )
        self.id: Optional[int] = None
        self.cluster: str = cluster or ""
        self.at_ms: int = int(at_ms)
        self.read_only_fork: bool = True
        self.nodes: List[str] = []
        self.forwards: List[Dict[str, Any]] = []

    async def __aenter__(self) -> "ClusterInspection":
        req = cluster_pb2.OpenInspectionRequest(
            at_ms=self._at_ms_req,
            forwards=self._specs,
            bind=self._bind,
            keep_alive=self._keep_alive,
        )
        if self._cluster_ref is not None:
            req.cluster = self._cluster_ref
        resp = await self._grpc.invoke(lambda s: s.OpenInspection(req))
        self.id = int(resp.id)
        self.cluster = resp.cluster
        self.at_ms = int(resp.at_ms)
        self.read_only_fork = bool(resp.read_only_fork)
        self.nodes = list(resp.nodes)
        self.forwards = [_bound_forward_to_dict(f) for f in resp.forwards]
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        await self.close()

    async def open_connection(
        self, node: str, guest_port: int
    ) -> Tuple[TunnelReader, TunnelWriter]:
        """Opens a direct full-duplex Python async stream to ``node:guest_port``
        over gRPC ``Tunnel`` with zero local TCP ports required."""
        if self.id is None:
            raise ClusterError("inspection session is not open")
        return await self._grpc.open_tunnel(self.id, node, guest_port)

    def local_proxy(
        self,
        node: str,
        guest_port: int,
        *,
        host: str = "127.0.0.1",
        port: int = 0,
        scheme: str = "http",
    ) -> LocalTcpProxy:
        """Returns an async context manager binding an ephemeral loopback TCP
        proxy backed by :meth:`open_connection` (for Playwright CDP, ``ssh``, etc.)."""
        return LocalTcpProxy(
            self, node, guest_port, host=host, port=port, scheme=scheme
        )

    async def close(self) -> None:
        try:
            if self.id is not None:
                inspect_id = self.id
                self.id = None
                try:
                    await self._grpc.invoke(
                        lambda s: s.CloseInspection(
                            cluster_pb2.CloseInspectionRequest(id=inspect_id)
                        )
                    )
                except Exception:
                    pass
        finally:
            if self._owns_client:
                await self._grpc.close()

    def _find(self, node: str, guest_port: int) -> Dict[str, Any]:
        for f in self.forwards:
            if f["node"] == node and int(f["guest_port"]) == int(guest_port):
                return f
        raise KeyError(f"no forward registered for {node}:{guest_port}")

    def port(self, node: str, guest_port: int) -> int:
        return int(self._find(node, guest_port)["host_port"])

    def addr(self, node: str, guest_port: int) -> Tuple[str, int]:
        f = self._find(node, guest_port)
        return (str(f["host"]), int(f["host_port"]))

    def url(self, node: str, guest_port: int, scheme: str = "http") -> str:
        host, port = self.addr(node, guest_port)
        return f"{scheme}://{host}:{port}"


class Cluster:
    """Async interactive controller for a deterministic multi-node Falsim cluster."""

    def __init__(
        self,
        name: str = "cluster",
        *,
        subnet: str = "10.0.0.0/24",
        latency_ms: Optional[int] = 1,
        latency_us: Optional[int] = None,
        jitter_ms: Optional[int] = None,
        jitter_us: Optional[int] = None,
        drop_ppm: int = 0,
        duplicate_ppm: int = 0,
        mem_mib: int = 128,
        cores: int = 1,
        stop_when: str = "driver",
        max_virtual_ms: int = 60_000,
        slice_us: Optional[int] = None,
        sched_fuzz_ppm: int = 0,
        packages: Optional[Sequence[str]] = None,
        seed: Optional[int] = None,
        schedule: Optional[int] = None,
        epoch: Optional[int] = None,
        faults: Optional[Sequence[Dict[str, Any]]] = None,
        fault_window_from_ms: Optional[int] = None,
        fault_window_until_ms: Optional[int] = None,
        nemesis: Optional[Union[Nemesis, Dict[str, Any]]] = None,
        nemesis_enabled: Optional[bool] = None,
        buggify: Optional[bool] = None,
        trigger_probes: Optional[Sequence[str]] = None,
        ebpf: Optional[EbpfInput] = None,
        keyframes: Optional[bool] = None,
        echo: bool = False,
        wall_timeout_ms: Optional[int] = None,
        clock: Optional[str] = None,
        swcount: Optional[str] = None,
        cpu: Optional[str] = None,
        falsim_bin: Optional[str] = None,
        target: Optional[str] = None,
        socket_path: Optional[str] = None,
        dedicated: bool = False,
        backend: Optional[str] = None,
        hotbed_url: Optional[str] = None,
    ) -> None:
        self.name = name
        self._network: Dict[str, Any] = {
            "subnet": subnet,
            "drop_ppm": drop_ppm,
            "duplicate_ppm": duplicate_ppm,
        }
        if latency_us is not None:
            self._network["latency_us"] = latency_us
        elif latency_ms is not None:
            self._network["latency_ms"] = latency_ms
        if jitter_us is not None:
            self._network["jitter_us"] = jitter_us
        elif jitter_ms is not None:
            self._network["jitter_ms"] = jitter_ms

        self._mem_mib = mem_mib
        self._cores = cores
        self._stop_when = stop_when
        self._max_virtual_ms = max_virtual_ms
        self._slice_us = slice_us
        sched_fuzz_val = int(sched_fuzz_ppm)
        if not (0 <= sched_fuzz_val <= 1_000_000):
            raise ValueError(
                f"sched_fuzz_ppm ({sched_fuzz_val}) must be in 0..=1_000_000"
            )
        self._sched_fuzz_ppm = sched_fuzz_val
        self._default_sched_fuzz_ppm = sched_fuzz_val
        self._packages = list(packages) if packages is not None else []
        self._seed = seed
        self._schedule = schedule
        self._epoch = epoch
        self._faults = list(faults) if faults is not None else []
        self._fault_window_from_ms = fault_window_from_ms
        self._fault_window_until_ms = fault_window_until_ms
        self._nemesis = nemesis.to_dict() if isinstance(nemesis, Nemesis) else nemesis
        self._nemesis_enabled = nemesis_enabled
        self._buggify = buggify
        self._trigger_probes: List[str] = (
            [str(p) for p in trigger_probes] if trigger_probes is not None else []
        )
        self._default_trigger_probes: List[str] = list(self._trigger_probes)
        self._ebpf: List[Dict[str, Any]] = normalize_ebpf_specs(ebpf)
        self._default_ebpf: List[Dict[str, Any]] = list(self._ebpf)
        self._keyframes = keyframes
        self._echo = echo
        self._wall_timeout_ms = wall_timeout_ms
        if dedicated:
            resolved_target = None
            resolved_socket = None
        else:
            resolved_target = target or os.environ.get("FALSIM_GRPC_TARGET")
            resolved_socket = (
                "auto"
                if socket_path == "auto"
                else (socket_path or os.environ.get("FALSIM_CLUSTER_SOCK"))
            )
        explicit_server_opts = (
            clock is not None or swcount is not None or cpu is not None
        )
        self._grpc = AsyncGrpcClient(
            falsim_bin=falsim_bin,
            target=resolved_target,
            socket_path=resolved_socket,
            clock=clock or os.environ.get("FALSIM_CLOCK"),
            swcount=swcount or os.environ.get("FALSIM_SWCOUNT"),
            cpu=cpu,
            strict_server_options=explicit_server_opts,
        )

        self._backend = backend
        self._hotbed_url = hotbed_url
        self._corpus_in: Optional[str] = None
        self._corpus_out: Optional[str] = None
        self._nodes: List[Dict[str, Any]] = []
        self._links: List[Dict[str, Any]] = []
        self._started = False
        self._finished = False
        self.result: Optional[Dict[str, Any]] = None

    def _host_path(self, path: Union[str, os.PathLike[str]]) -> str:
        raw = os.fspath(path)
        if _is_uri_ref(raw):
            return raw
        if self._grpc.is_local_target:
            return _prefix_cwd(raw)
        return raw

    @staticmethod
    def _context_relative_path(path: Union[str, os.PathLike[str]]) -> str:
        """Converts a PathLike to its filesystem string without cwd-rebasing
        (for paths relative to a Docker build context or pre-validation)."""
        return os.fspath(path)

    def _oci_image_ref(self, ref: str) -> str:
        for prefix in ("oci-archive:", "docker-archive:", "oci-dir:"):
            if ref.startswith(prefix):
                rest = ref[len(prefix) :]
                if rest:
                    return f"{prefix}{self._host_path(rest)}"
                return ref
        return ref

    def _normalize_build_spec(
        self, build: Union[str, os.PathLike[str], Dict[str, Any]]
    ) -> Dict[str, Any]:
        if isinstance(build, (str, os.PathLike)):
            raw_ctx = self._context_relative_path(build)
            if not raw_ctx.strip():
                raise ValueError("build context must not be empty")
            return {"context": self._host_path(raw_ctx)}
        if not isinstance(build, dict):
            raise TypeError(
                "build must be a path string/PathLike or dict with context/dockerfile/target/args"
            )
        ctx = build.get("context", ".")
        raw_ctx = self._context_relative_path(ctx)
        if not raw_ctx.strip():
            raise ValueError("build.context must not be empty")
        out: Dict[str, Any] = {"context": self._host_path(raw_ctx)}
        dockerfile = build.get("dockerfile")
        if dockerfile is not None:
            raw_df = self._context_relative_path(dockerfile)
            if not raw_df.strip():
                raise ValueError("build.dockerfile must not be empty")
            out["dockerfile"] = raw_df
        target = build.get("target")
        if target is not None:
            if not str(target).strip():
                raise ValueError("build.target must not be empty")
            out["target"] = str(target)
        args = build.get("args")
        if args is not None:
            if isinstance(args, dict):
                out["args"] = {str(k): str(v) for k, v in args.items()}
            else:
                parsed_args: Dict[str, str] = {}
                for item in args:
                    if "=" not in item:
                        raise ValueError(
                            f"build.args entry {item!r} must be in KEY=VALUE form"
                        )
                    k, v = item.split("=", 1)
                    parsed_args[k] = v
                out["args"] = parsed_args
        return out

    def _resolve_cluster(self, cluster: Optional[str]) -> Optional[str]:
        if cluster is not None:
            return _resolve_local_cluster_selector(cluster, self._grpc.is_local_target)
        if self._finished and isinstance(self.result, dict):
            run_id = self.result.get("id")
            if isinstance(run_id, str) and run_id:
                return run_id
        return None

    def add_node(
        self,
        name: str,
        command: Optional[Union[str, Sequence[str]]] = None,
        *,
        ip: Optional[str] = None,
        role: str = "service",
        zone: Optional[str] = None,
        rack: Optional[str] = None,
        dc: Optional[str] = None,
        root: Optional[Union[str, os.PathLike[str]]] = None,
        root_hash: Optional[str] = None,
        image: Optional[str] = None,
        build: Optional[Union[str, os.PathLike[str], Dict[str, Any]]] = None,
        packages: Optional[Sequence[str]] = None,
        entrypoint: Optional[Union[str, Sequence[str]]] = None,
        env: Optional[Union[Dict[str, str], Sequence[str]]] = None,
        cwd: Optional[str] = None,
        uid: Optional[int] = None,
        gid: Optional[int] = None,
        mem_mib: Optional[int] = None,
        cores: Optional[int] = None,
        clock_skew_ms: int = 0,
        clock_drift_ppm: int = 0,
        display: bool = False,
        display_width: Optional[int] = None,
        display_height: Optional[int] = None,
        disk_mib: Optional[int] = None,
        disk_image: Optional[Union[str, os.PathLike[str]]] = None,
        disk_mount: Optional[str] = None,
        nested_kvm: bool = False,
        files: Optional[
            Dict[str, Union[str, Tuple[str, int], Dict[str, Any]]]
        ] = None,
        mounts: Optional[
            Sequence[
                Union[
                    Tuple[Union[str, os.PathLike[str]], str],
                    Dict[str, Any],
                ]
            ]
        ] = None,
        aliases: Optional[Sequence[str]] = None,
        extra_hosts: Optional[Union[Dict[str, str], Sequence[str]]] = None,
        ebpf: Optional[EbpfInput] = None,
    ) -> NodeHandle:
        """Registers a node before calling :meth:`start`."""
        if self._started:
            raise ClusterError("cannot add nodes after cluster.start()")
        if command is None and image is None and build is None and entrypoint is None:
            raise ValueError("add_node requires command, entrypoint, image, or build")
        root_sources = (
            int(root is not None)
            + int(image is not None or build is not None)
            + int(bool(packages))
        )
        if root_sources > 1:
            raise ValueError("add_node accepts at most one of image/build, root, or packages")
        if build is not None and image is not None:
            if image.strip().startswith(
                ("oci-archive:", "docker-archive:", "oci-dir:", "docker-daemon:")
            ):
                raise ValueError(
                    "add_node cannot combine build with a local OCI prefix in image"
                )
        if command is None:
            cmd: List[str] = []
        elif isinstance(command, str):
            cmd = ["/bin/sh", "-c", command]
        else:
            cmd = list(command)
        env_list: List[str] = []
        if isinstance(env, dict):
            env_list = [f"{k}={v}" for k, v in env.items()]
        elif env is not None:
            env_list = list(env)
        file_list: List[Dict[str, Any]] = []
        if files:
            for p, spec_val in files.items():
                if isinstance(spec_val, tuple):
                    contents, mode = spec_val
                    file_list.append({"path": p, "contents": contents, "mode": int(mode)})
                elif isinstance(spec_val, dict):
                    entry: Dict[str, Any] = {
                        "path": p,
                        "contents": str(spec_val["contents"]),
                    }
                    if spec_val.get("mode") is not None:
                        entry["mode"] = int(spec_val["mode"])
                    file_list.append(entry)
                else:
                    file_list.append({"path": p, "contents": spec_val})
        node: Dict[str, Any] = {
            "name": name,
            "role": role,
            "command": cmd,
            "env": env_list,
            "clock_skew_ms": clock_skew_ms,
            "clock_drift_ppm": clock_drift_ppm,
            "files": file_list,
        }
        if ip is not None:
            node["ip"] = ip
        if zone is not None:
            node["zone"] = zone
        if rack is not None:
            node["rack"] = rack
        if dc is not None:
            node["dc"] = dc
        if root is not None:
            node["root"] = self._host_path(root)
        if root_hash is not None:
            node["root_hash"] = str(root_hash)
        if image is not None:
            node["image"] = self._oci_image_ref(image)
        if build is not None:
            node["build"] = self._normalize_build_spec(build)
        if packages is not None:
            node["packages"] = list(packages)
        if entrypoint is not None:
            node["entrypoint"] = (
                shlex.split(entrypoint) if isinstance(entrypoint, str) else list(entrypoint)
            )
        if cwd is not None:
            node["cwd"] = cwd
        if uid is not None:
            node["uid"] = uid
        if gid is not None:
            node["gid"] = gid
        if mem_mib is not None:
            node["mem_mib"] = mem_mib
        if cores is not None:
            node["cores"] = cores
        if display:
            node["display"] = True
        if display_width is not None:
            node["display_width"] = display_width
        if display_height is not None:
            node["display_height"] = display_height
        if disk_mib is not None:
            node["disk_mib"] = disk_mib
        if disk_image is not None:
            node["disk_image"] = self._host_path(disk_image)
        if disk_mount is not None:
            node["disk_mount"] = disk_mount
        if nested_kvm:
            node["nested_kvm"] = True
        if aliases:
            node["aliases"] = list(aliases)
        if mounts:
            mount_list: List[Dict[str, Any]] = []
            for m in mounts:
                if isinstance(m, tuple):
                    src, dst = m
                    mount_list.append(
                        {
                            "source": self._host_path(src),
                            "target": str(dst),
                            "read_only": True,
                        }
                    )
                else:
                    mount_list.append(
                        {
                            "source": self._host_path(m["source"]),
                            "target": str(m["target"]),
                            "read_only": bool(m.get("read_only", True)),
                        }
                    )
            node["mounts"] = mount_list
        if extra_hosts:
            if isinstance(extra_hosts, dict):
                node["extra_hosts"] = [f"{h}:{ip}" for h, ip in extra_hosts.items()]
            else:
                node["extra_hosts"] = list(extra_hosts)
        if ebpf is not None:
            specs = normalize_ebpf_specs(ebpf)
            if specs:
                node["ebpf"] = specs
        self._nodes.append(node)
        return NodeHandle(self, name)

    def add_link(
        self,
        src: str,
        dst: str,
        *,
        latency_ms: Optional[int] = None,
        latency_us: Optional[int] = None,
        jitter_ms: Optional[int] = None,
        jitter_us: Optional[int] = None,
        drop_ppm: Optional[int] = None,
        bidirectional: bool = True,
    ) -> None:
        """Adds an initial link override before :meth:`start`."""
        pairs = [(src, dst), (dst, src)] if bidirectional else [(src, dst)]
        for a, b in pairs:
            entry: Dict[str, Any] = {"from": a, "to": b}
            if latency_ms is not None:
                entry["latency_ms"] = latency_ms
            if latency_us is not None:
                entry["latency_us"] = latency_us
            if jitter_ms is not None:
                entry["jitter_ms"] = jitter_ms
            if jitter_us is not None:
                entry["jitter_us"] = jitter_us
            if drop_ppm is not None:
                entry["drop_ppm"] = drop_ppm
            self._links.append(entry)

    def node(self, name: str) -> NodeHandle:
        """Returns a :class:`NodeHandle` for ``name`` (useful after :meth:`from_snapshot`)."""
        return NodeHandle(self, name)

    def to_spec(
        self,
        *,
        mem_mib: Optional[int] = None,
        cores: Optional[int] = None,
        max_virtual_ms: Optional[int] = None,
    ) -> Dict[str, Any]:
        """Serializes this cluster's declarative configuration into a
        self-contained ``ClusterSpecFile`` dictionary."""
        if not self._nodes:
            raise ClusterError("to_spec() requires at least one node registered via add_node()")
        network = dict(self._network)
        if self._links:
            network["links"] = [dict(l) for l in self._links]
        spec: Dict[str, Any] = {
            "name": self.name,
            "mem_mib": int(mem_mib if mem_mib is not None else self._mem_mib),
            "cores": int(cores if cores is not None else self._cores),
            "stop_when": self._stop_when,
            "max_virtual_ms": int(
                max_virtual_ms if max_virtual_ms is not None else self._max_virtual_ms
            ),
            "network": network,
            "packages": list(self._packages),
            "nodes": [dict(n) for n in self._nodes],
        }
        if self._slice_us is not None:
            spec["slice_us"] = int(self._slice_us)
        if getattr(self, "_sched_fuzz_ppm", 0) > 0:
            spec["sched_fuzz_ppm"] = int(self._sched_fuzz_ppm)
        if self._faults:
            spec["faults"] = list(self._faults)
        if self._nemesis is not None:
            spec["nemesis"] = dict(self._nemesis)
        spec_triggers = getattr(self, "_trigger_probes", None)
        if spec_triggers:
            spec["trigger_probes"] = list(spec_triggers)
        spec_ebpf = getattr(self, "_ebpf", None)
        if spec_ebpf:
            spec["ebpf"] = [dict(e) for e in spec_ebpf]
        corpus_in = getattr(self, "_corpus_in", None)
        if corpus_in is not None:
            spec["corpus_in"] = corpus_in
        corpus_out = getattr(self, "_corpus_out", None)
        if corpus_out is not None:
            spec["corpus_out"] = corpus_out
        return spec

    def to_explore_request(
        self,
        spec_path: Optional[Union[str, os.PathLike[str]]] = None,
        *,
        mode: str = "guided",
        branches: Optional[int] = None,
        time_budget_ms: Optional[int] = None,
        sample_ms: int = 20,
        edge_buckets: str = "presence",
        sancov: str = "all",
        sancov_nodes: Optional[Sequence[str]] = None,
        warm_ms: int = 50,
        warm_until_signal: Optional[str] = None,
        quiesce_ms: int = 0,
        warm_cache: bool = True,
        seed: Optional[int] = None,
        jobs: Optional[int] = None,
        epoch: Optional[int] = None,
        mem_mib: Optional[int] = None,
        cores: Optional[int] = None,
        max_virtual_ms: Optional[int] = None,
        nemesis: bool = False,
        buggify: bool = False,
        jitter_ms: Optional[int] = None,
        jitter_us: Optional[int] = None,
        disk_faults: Optional[Union[DiskFaults, Dict[str, Any]]] = None,
        all: bool = False,
        max_failure_groups: Optional[int] = None,
        abort_on_systematic_failure: bool = True,
        strict_properties: bool = False,
        edge_pause_ppm: int = 0,
        edge_pause_mode: str = "uniform",
        sched_fuzz_ppm: Optional[int] = None,
        record_failure: bool = False,
        record_max_groups: Optional[int] = None,
        minimize: bool = False,
        minimize_max_trials: Optional[int] = None,
        minimize_budget_ms: Optional[int] = None,
        want_report_html: bool = False,
        want_repro: bool = False,
        wall_timeout_ms: Optional[int] = None,
        sites_from: Optional[Sequence[Union[str, os.PathLike[str]]]] = None,
        known_probes: Optional[Sequence[str]] = None,
        trigger_probes: Optional[Sequence[str]] = None,
        shards: int = 1,
        arch: Optional[str] = None,
        node: Optional[str] = None,
        mem_bytes: Optional[int] = None,
        cpus: Optional[int] = None,
        timeout_seconds: Optional[int] = None,
        override: Optional[Dict[str, Optional[Union[str, Dict[str, Any]]]]] = None,
    ) -> Dict[str, Any]:
        """Builds a self-contained ``POST /explore`` request payload for
        Hotbed's L0 bare-metal Falsim bridge (including client-side ELF probe
        extraction from ``sites_from``)."""
        if spec_path is not None:
            with open(spec_path, "r", encoding="utf-8") as fh:
                spec_dict = json.load(fh)
        else:
            spec_dict = self.to_spec(
                mem_mib=mem_mib, cores=cores, max_virtual_ms=max_virtual_ms
            )
        eff_sched_fuzz_ppm = (
            int(sched_fuzz_ppm)
            if sched_fuzz_ppm is not None
            else (getattr(self, "_sched_fuzz_ppm", 0) if spec_path is None else 0)
        )
        if not (0 <= eff_sched_fuzz_ppm <= 1_000_000):
            raise ClusterError(
                f"sched_fuzz_ppm ({eff_sched_fuzz_ppm}) must be in 0..=1_000_000"
            )
        if spec_path is None:
            if eff_sched_fuzz_ppm > 0:
                spec_dict["sched_fuzz_ppm"] = eff_sched_fuzz_ppm
            else:
                spec_dict.pop("sched_fuzz_ppm", None)
        options: Dict[str, Any] = {
            "mode": mode,
            "sample_ms": int(sample_ms),
            "edge_buckets": edge_buckets,
            "sancov": sancov,
            "warm_ms": int(warm_ms),
            "quiesce_ms": int(quiesce_ms),
            "warm_cache": bool(warm_cache),
            "seed": int(seed if seed is not None else (self._seed or 0)),
            "nemesis_enabled": bool(nemesis),
            "buggify": bool(buggify),
            "all": bool(all),
            "abort_on_systematic_failure": bool(abort_on_systematic_failure),
            "strict_properties": bool(strict_properties),
            "edge_pause_ppm": int(edge_pause_ppm),
            "edge_pause_mode": edge_pause_mode,
            "sched_fuzz_ppm": eff_sched_fuzz_ppm,
            "record_failure": bool(record_failure),
            "minimize": bool(minimize),
            "want_report_html": bool(want_report_html),
            "want_repro": bool(want_repro),
        }
        if branches is not None:
            options["branches"] = int(branches)
        if time_budget_ms is not None:
            options["time_budget_ms"] = int(time_budget_ms)
        if warm_until_signal is not None:
            options["warm_until_signal"] = str(warm_until_signal)
        if jobs is not None:
            options["jobs"] = int(jobs)
        if epoch is not None:
            options["epoch"] = int(epoch)
        elif self._epoch is not None:
            options["epoch"] = int(self._epoch)
        if spec_path is not None:
            if mem_mib is not None:
                options["mem_mib"] = int(mem_mib)
            if cores is not None:
                options["cores"] = int(cores)
            if max_virtual_ms is not None:
                options["max_virtual_ms"] = int(max_virtual_ms)
        if jitter_ms is not None:
            options["jitter_ms"] = int(jitter_ms)
        if jitter_us is not None:
            options["jitter_us"] = int(jitter_us)
        if disk_faults is not None:
            options["disk_faults"] = (
                disk_faults.to_dict()
                if isinstance(disk_faults, DiskFaults)
                else dict(disk_faults)
            )
        if max_failure_groups is not None:
            options["max_failure_groups"] = int(max_failure_groups)
        if record_max_groups is not None:
            options["record_max_groups"] = int(record_max_groups)
        if minimize_max_trials is not None:
            options["minimize_max_trials"] = int(minimize_max_trials)
        if minimize_budget_ms is not None:
            options["minimize_budget_ms"] = int(minimize_budget_ms)
        if wall_timeout_ms is not None:
            options["wall_timeout_ms"] = int(wall_timeout_ms)
        if sancov_nodes is not None:
            options["sancov_nodes"] = [str(n) for n in sancov_nodes]
        if trigger_probes:
            options["trigger_probes"] = [str(p) for p in trigger_probes]

        probes = collect_known_probes(
            known_probes=known_probes,
            sites_from=sites_from,
        )
        req: Dict[str, Any] = {
            "spec": spec_dict,
            "options": options,
            "known_probes": probes,
            "shards": max(1, int(shards)),
            "mem_bytes": (
                int(mem_bytes)
                if mem_bytes is not None
                else estimate_hotbed_mem_bytes(spec_dict, jobs if jobs is not None else 1)
            ),
        }
        if arch is not None and arch.strip():
            req["arch"] = arch.strip()
        if node is not None and node.strip():
            req["node"] = node.strip()
        if cpus is not None:
            req["cpus"] = int(cpus)
        elif jobs is not None:
            req["cpus"] = max(1, int(jobs))
        if timeout_seconds is not None:
            req["timeout_seconds"] = int(timeout_seconds)
        if want_report_html:
            req["want_report_html"] = True
        if want_repro:
            req["want_repro"] = True
        normalized_override = normalize_hotbed_overrides(override)
        if normalized_override is not None:
            req["override"] = normalized_override
        return req

    def _build_start_params(self) -> Dict[str, Any]:
        if not self._nodes:
            raise ClusterError("add at least one node before calling start()")
        params: Dict[str, Any] = {
            "name": self.name,
            "mem_mib": self._mem_mib,
            "cores": self._cores,
            "stop_when": self._stop_when,
            "max_virtual_ms": self._max_virtual_ms,
            "echo": self._echo,
            "network": self._network,
            "links": self._links,
            "packages": self._packages,
            "nodes": self._nodes,
        }
        if self._slice_us is not None:
            params["slice_us"] = self._slice_us
        if getattr(self, "_sched_fuzz_ppm", 0) > 0:
            params["sched_fuzz_ppm"] = self._sched_fuzz_ppm
        if self._seed is not None:
            params["seed"] = self._seed
        if self._schedule is not None:
            params["schedule"] = self._schedule
        if self._epoch is not None:
            params["epoch"] = self._epoch
        if self._faults:
            params["faults"] = self._faults
        if self._fault_window_from_ms is not None:
            params["fault_window_from_ms"] = self._fault_window_from_ms
        if self._fault_window_until_ms is not None:
            params["fault_window_until_ms"] = self._fault_window_until_ms
        if self._nemesis is not None:
            params["nemesis"] = self._nemesis
        spec_ebpf = getattr(self, "_ebpf", None)
        if spec_ebpf:
            params["ebpf"] = [dict(e) for e in spec_ebpf]
        if self._nemesis_enabled is not None:
            params["nemesis_enabled"] = self._nemesis_enabled
        if self._buggify is not None:
            params["buggify"] = self._buggify
        if self._keyframes is not None:
            params["keyframes"] = self._keyframes
        if self._wall_timeout_ms is not None:
            params["wall_timeout_ms"] = self._wall_timeout_ms
        return params

    async def start(self) -> Dict[str, Any]:
        """Boots all configured VMs and begins deterministic recording."""
        params = self._build_start_params()
        resp = await self._grpc.invoke(
            lambda s: s.Start(cluster_pb2.StartRequest(params_json=json.dumps(params)))
        )
        self._started = True
        self._finished = False
        self.result = None
        return json.loads(resp.json)

    async def run_fork_tree(
        self,
        *,
        cache_dir: Optional[Union[str, os.PathLike[str]]] = None,
        cache_key: Optional[str] = None,
        branches_override: Optional[Sequence[Any]] = None,
        max_workers: Optional[int] = None,
        max_depth: Optional[int] = None,
        timeout_ms: Optional[int] = None,
        wall_timeout_ms: Optional[int] = None,
        keyframes: Optional[bool] = None,
        echo: Optional[bool] = None,
        no_cache: bool = False,
        no_leaf_cache: bool = False,
        fresh_seed: Optional[int] = None,
    ) -> Dict[str, Any]:
        """Runs this cluster while servicing in-guest ``/sim/*`` control calls
        and expanding any guest ``POST /fork`` calls into parallel CoW children."""
        if not self._started:
            effective_backend = resolve_backend(getattr(self, "_backend", None))
            if effective_backend == "hotbed":
                if (
                    cache_dir is not None
                    or cache_key is not None
                    or branches_override is not None
                    or max_workers is not None
                    or max_depth is not None
                    or timeout_ms is not None
                    or no_cache
                    or no_leaf_cache
                    or fresh_seed is not None
                ):
                    raise ClusterError(
                        "run_fork_tree with fork cache, branch override, depth, timeout, "
                        "fresh_seed, or worker options is not yet supported with backend='hotbed'; "
                        "use backend='local'"
                    )
                return await self.run_spec(
                    None,
                    seed=self._seed,
                    schedule=self._schedule,
                    epoch=self._epoch,
                    mem_mib=self._mem_mib,
                    cores=self._cores,
                    max_virtual_ms=self._max_virtual_ms,
                    nemesis_enabled=self._nemesis_enabled,
                    buggify=self._buggify,
                    keyframes=keyframes if keyframes is not None else self._keyframes,
                    wall_timeout_ms=(
                        wall_timeout_ms if wall_timeout_ms is not None else self._wall_timeout_ms
                    ),
                    backend="hotbed",
                )
        req = cluster_pb2.RunForkTreeRequest()
        if not self._started:
            req.start_params_json = json.dumps(self._build_start_params())
        if cache_dir is not None:
            req.cache_dir = self._host_path(cache_dir)
        if cache_key is not None:
            req.cache_key = cache_key
        if branches_override is not None:
            req.branches_override_json = json.dumps(list(branches_override))
        if max_workers is not None:
            req.max_workers = int(max_workers)
        if max_depth is not None:
            req.max_depth = int(max_depth)
        if timeout_ms is not None:
            req.timeout_ms = int(timeout_ms)
        if wall_timeout_ms is not None:
            req.wall_timeout_ms = int(wall_timeout_ms)
        if keyframes is not None:
            req.keyframes = bool(keyframes)
        if echo is not None:
            req.echo = bool(echo)
        if no_cache:
            req.no_cache = True
        if no_leaf_cache:
            req.no_leaf_cache = True
        if fresh_seed is not None:
            req.fresh_seed = int(fresh_seed)
        resp = await self._grpc.invoke(lambda s: s.RunForkTree(req))
        report = json.loads(resp.json)
        if isinstance(report, dict) and report.get("root_cluster_id") and "id" not in report:
            report["id"] = report["root_cluster_id"]
        self._started = False
        self._finished = True
        self.result = report
        return report

    async def status(self) -> Dict[str, Any]:
        resp = await self._grpc.invoke(lambda s: s.Status(cluster_pb2.Empty()))
        return json.loads(resp.json)

    async def advance(
        self,
        *,
        ms: Optional[int] = None,
        us: Optional[int] = None,
        ns: Optional[int] = None,
        until_ms: Optional[int] = None,
        wall_timeout_ms: Optional[int] = None,
    ) -> Dict[str, Any]:
        req = cluster_pb2.AdvanceRequest()
        if ms is not None:
            req.ms = int(ms)
        if us is not None:
            req.us = int(us)
        if ns is not None:
            req.ns = int(ns)
        if until_ms is not None:
            req.until_ms = int(until_ms)
        if wall_timeout_ms is not None:
            req.wall_timeout_ms = int(wall_timeout_ms)
        resp = await self._grpc.invoke(lambda s: s.Advance(req))
        return json.loads(resp.json)

    async def wait_signal(
        self,
        name: Optional[str] = None,
        *,
        names: Optional[Sequence[str]] = None,
        node: Optional[str] = None,
        nodes: Optional[Sequence[str]] = None,
        barrier: Optional[bool] = None,
        timeout_ms: Optional[int] = 10_000,
        from_start: bool = False,
        wall_timeout_ms: Optional[int] = None,
        detect_deadlock: bool = True,
        check: bool = True,
    ) -> Optional[SignalEvent]:
        """Waits for a guest to hit ``http://falsim/signal/<name>`` or ``/barrier/<name>``."""
        req = cluster_pb2.WaitSignalRequest(
            from_start=bool(from_start),
            detect_deadlock=bool(detect_deadlock),
        )
        if name is not None:
            req.name = name
        if names is not None:
            req.names.extend(names)
        if node is not None:
            req.node = node
        if nodes is not None:
            req.nodes.extend(nodes)
        if barrier is not None:
            req.barrier = bool(barrier)
        if timeout_ms is not None:
            req.timeout_ms = int(timeout_ms)
        if wall_timeout_ms is not None:
            req.wall_timeout_ms = int(wall_timeout_ms)
        resp = await self._grpc.invoke(lambda s: s.WaitSignal(req))
        res = json.loads(resp.json)
        if res.get("matched") and res.get("signal") is not None:
            return SignalEvent.from_dict(res["signal"])
        if check:
            if res.get("deadlock") is not None:
                raise DeadlockError(res["deadlock"])
            wanted = list(names) if names is not None else ([name] if name else ["*"])
            at_ms = int(res["cluster_ns"]) / 1_000_000.0
            extras: List[str] = []
            bars = res.get("waiting_barriers") or []
            if bars:
                extras.append(
                    "parked barriers: "
                    + ", ".join(f"{b['node']}:{b['name']}" for b in bars)
                )
            unconsumed = res.get("unconsumed_signals") or []
            if unconsumed:
                extras.append(
                    "unconsumed signals: "
                    + ", ".join(
                        f"{s['node']}:{'barrier' if s.get('barrier') else 'signal'}:{s['name']}"
                        for s in unconsumed
                    )
                )
            suffix = f" ({'; '.join(extras)})" if extras else ""
            raise AssertionError(
                f"timed out waiting for signal {wanted!r} at {at_ms:.1f}ms{suffix}"
            )
        return None

    async def wait_probe(
        self,
        name: Optional[str] = None,
        *,
        names: Optional[Sequence[str]] = None,
        node: Optional[str] = None,
        nodes: Optional[Sequence[str]] = None,
        min_hits: Optional[int] = None,
        timeout_ms: Optional[int] = 10_000,
        from_start: bool = False,
        wall_timeout_ms: Optional[int] = None,
        detect_deadlock: bool = True,
        check: bool = True,
    ) -> Optional[ProbeEvent]:
        """Waits for a zero-exit ``/dev/falsim-cov`` (or legacy HTTP ``/probe/``)
        probe to reach its hit threshold and pauses on that exact slice boundary.

        When ``min_hits`` is ``None`` and ``from_start`` is ``False``, waits for
        the next hit (``current_hits + 1``); when ``from_start`` is ``True``,
        returns immediately if the probe was already hit (``>= 1``). When
        ``min_hits`` is given, waits until total hits across the watched nodes
        reach at least ``min_hits``.
        """
        req = cluster_pb2.WaitProbeRequest(
            from_start=bool(from_start),
            detect_deadlock=bool(detect_deadlock),
        )
        if name is not None:
            req.name = name
        if names is not None:
            req.names.extend(names)
        if node is not None:
            req.node = node
        if nodes is not None:
            req.nodes.extend(nodes)
        if min_hits is not None:
            req.min_hits = int(min_hits)
        if timeout_ms is not None:
            req.timeout_ms = int(timeout_ms)
        if wall_timeout_ms is not None:
            req.wall_timeout_ms = int(wall_timeout_ms)
        resp = await self._grpc.invoke(lambda s: s.WaitProbe(req))
        res = json.loads(resp.json)
        if res.get("matched") and res.get("probe") is not None:
            return ProbeEvent.from_dict(res["probe"])
        if check:
            if res.get("deadlock") is not None:
                raise DeadlockError(res["deadlock"])
            wanted = list(names) if names is not None else ([name] if name else [])
            at_ms = int(res["cluster_ns"]) / 1_000_000.0
            extras: List[str] = []
            bars = res.get("waiting_barriers") or []
            if bars:
                extras.append(
                    "parked barriers: "
                    + ", ".join(f"{b['node']}:{b['name']}" for b in bars)
                )
            suffix = f" ({'; '.join(extras)})" if extras else ""
            raise AssertionError(
                f"timed out waiting for probe {wanted!r} at {at_ms:.1f}ms{suffix}"
            )
        return None

    async def release(
        self,
        name: str,
        body: Any = None,
        *,
        node: Optional[str] = None,
        status: int = 200,
    ) -> Dict[str, Any]:
        """Releases guests blocked on ``http://falsim/barrier/<name>`` with ``body``."""
        if body is None:
            raw_body = b""
            content_type = "application/x-falsim-empty"
        elif isinstance(body, bytes):
            raw_body = body
            content_type = "application/octet-stream"
        elif isinstance(body, str):
            raw_body = body.encode("utf-8")
            content_type = "text/plain; charset=utf-8"
        else:
            raw_body = json.dumps(body).encode("utf-8")
            content_type = "application/json"

        req = cluster_pb2.ReleaseRequest(
            name=name,
            status=int(status),
            content_type=content_type,
            body=raw_body,
        )
        if node is not None:
            req.node = node
        resp = await self._grpc.invoke(lambda s: s.Release(req))
        return {
            "cluster_ns": int(resp.cluster_ns),
            "cluster_step": int(resp.cluster_step),
            "released": int(resp.released),
        }

    async def signals(self, *, since: int = 0) -> List[SignalEvent]:
        """Returns all recorded ``http://falsim`` signals with ``seq > since``."""
        resp = await self._grpc.invoke(
            lambda s: s.Signals(cluster_pb2.SignalsRequest(since=int(since)))
        )
        res = json.loads(resp.json)
        return [SignalEvent.from_dict(d) for d in res.get("signals", [])]

    async def wait_exit(
        self,
        node: Optional[str] = None,
        *,
        timeout_ms: Optional[int] = 30_000,
        wall_timeout_ms: Optional[int] = None,
        detect_deadlock: bool = True,
        check: bool = True,
    ) -> Dict[str, Any]:
        req = cluster_pb2.WaitExitRequest(detect_deadlock=bool(detect_deadlock))
        if node is not None:
            req.node = node
        if timeout_ms is not None:
            req.timeout_ms = int(timeout_ms)
        if wall_timeout_ms is not None:
            req.wall_timeout_ms = int(wall_timeout_ms)
        resp = await self._grpc.invoke(lambda s: s.WaitExit(req))
        res = json.loads(resp.json)
        if check and not res.get("exited") and res.get("deadlock") is not None:
            raise DeadlockError(res["deadlock"])
        return res

    async def partition(
        self,
        a: Iterable[str],
        b: Optional[Iterable[str]] = None,
        *,
        symmetric: bool = True,
    ) -> Dict[str, Any]:
        req = cluster_pb2.PartitionRequest(
            a=list(a),
            has_b=b is not None,
            symmetric=bool(symmetric),
        )
        if b is not None:
            req.b.extend(b)
        resp = await self._grpc.invoke(lambda s: s.Partition(req))
        return {
            "cluster_ns": int(resp.cluster_ns),
            "cluster_step": int(resp.cluster_step),
            "blocked_links": int(resp.blocked_links),
        }

    async def heal(
        self,
        a: Optional[Iterable[str]] = None,
        b: Optional[Iterable[str]] = None,
    ) -> Dict[str, Any]:
        req = cluster_pb2.HealRequest(has_a=a is not None, has_b=b is not None)
        if a is not None:
            req.a.extend(a)
        if b is not None:
            req.b.extend(b)
        resp = await self._grpc.invoke(lambda s: s.Heal(req))
        return {
            "cluster_ns": int(resp.cluster_ns),
            "cluster_step": int(resp.cluster_step),
        }

    async def set_link(
        self,
        src: str,
        dst: str,
        *,
        latency_ms: Optional[int] = None,
        latency_us: Optional[int] = None,
        jitter_ms: Optional[int] = None,
        jitter_us: Optional[int] = None,
        drop_ppm: Optional[int] = None,
        duplicate_ppm: Optional[int] = None,
        bidirectional: bool = True,
    ) -> Dict[str, Any]:
        req = cluster_pb2.SetLinkRequest(
            **{"from": src, "to": dst, "bidirectional": bool(bidirectional)}
        )
        if latency_ms is not None:
            req.latency_ms = int(latency_ms)
        if latency_us is not None:
            req.latency_us = int(latency_us)
        if jitter_ms is not None:
            req.jitter_ms = int(jitter_ms)
        if jitter_us is not None:
            req.jitter_us = int(jitter_us)
        if drop_ppm is not None:
            req.drop_ppm = int(drop_ppm)
        if duplicate_ppm is not None:
            req.duplicate_ppm = int(duplicate_ppm)
        resp = await self._grpc.invoke(lambda s: s.SetLink(req))
        return {
            "cluster_ns": int(resp.cluster_ns),
            "cluster_step": int(resp.cluster_step),
        }

    async def crash(self, node: str) -> Dict[str, Any]:
        resp = await self._grpc.invoke(
            lambda s: s.Crash(cluster_pb2.NodeRequest(node=node))
        )
        return {
            "cluster_ns": int(resp.cluster_ns),
            "cluster_step": int(resp.cluster_step),
            "boot_count": int(resp.boot_count),
        }

    async def restart(self, node: str) -> Dict[str, Any]:
        resp = await self._grpc.invoke(
            lambda s: s.Restart(cluster_pb2.NodeRequest(node=node))
        )
        return {
            "cluster_ns": int(resp.cluster_ns),
            "cluster_step": int(resp.cluster_step),
            "boot_count": int(resp.boot_count),
        }

    async def replace_node(self, node: str) -> Dict[str, Any]:
        """Permanently replaces ``node``: kills it if running, wipes its
        persistent virtual disk to a fresh empty disk of the same capacity,
        increments its incarnation counter, and boots a fresh replacement VM."""
        resp = await self._grpc.invoke(
            lambda s: s.ReplaceNode(cluster_pb2.NodeRequest(node=node))
        )
        return {
            "cluster_ns": int(resp.cluster_ns),
            "cluster_step": int(resp.cluster_step),
            "boot_count": int(resp.boot_count),
            "incarnation": int(resp.incarnation),
        }

    async def disk_stats(self, node: str) -> Optional[Dict[str, Any]]:
        """Returns I/O and power-loss cache statistics for ``node``'s paravirtual
        disk (``/dev/rwd0``), or ``None`` if no disk was attached."""
        resp = await self._grpc.invoke(
            lambda s: s.DiskStats(cluster_pb2.NodeRequest(node=node))
        )
        return json.loads(resp.json).get("disk")

    async def set_disk_faults(
        self,
        node: str,
        faults: Optional[DiskFaults] = None,
        *,
        seed: int = 0,
        read_latency_us: int = 0,
        write_latency_us: int = 0,
        flush_latency_us: int = 0,
        jitter_us: int = 0,
        partial_flush_on_crash_ppm: int = 0,
        torn_write_on_crash_ppm: int = 0,
        io_error_ppm: int = 0,
        arm_after_mount: bool = False,
        fail_writes_only: bool = False,
    ) -> Dict[str, Any]:
        """Configures deterministic disk fault injection on ``node``'s virtual disk."""
        cfg = faults if faults is not None else DiskFaults(
            seed=seed,
            read_latency_us=read_latency_us,
            write_latency_us=write_latency_us,
            flush_latency_us=flush_latency_us,
            jitter_us=jitter_us,
            partial_flush_on_crash_ppm=partial_flush_on_crash_ppm,
            torn_write_on_crash_ppm=torn_write_on_crash_ppm,
            io_error_ppm=io_error_ppm,
            arm_after_mount=arm_after_mount,
            fail_writes_only=fail_writes_only,
        )
        req = cluster_pb2.SetDiskFaultsRequest(
            node=node,
            seed=int(cfg.seed),
            read_latency_us=int(cfg.read_latency_us),
            write_latency_us=int(cfg.write_latency_us),
            flush_latency_us=int(cfg.flush_latency_us),
            jitter_us=int(cfg.jitter_us),
            partial_flush_on_crash_ppm=int(cfg.partial_flush_on_crash_ppm),
            torn_write_on_crash_ppm=int(cfg.torn_write_on_crash_ppm),
            io_error_ppm=int(cfg.io_error_ppm),
            arm_after_mount=bool(cfg.arm_after_mount),
            fail_writes_only=bool(cfg.fail_writes_only),
        )
        resp = await self._grpc.invoke(lambda s: s.SetDiskFaults(req))
        return {
            "cluster_ns": int(resp.cluster_ns),
            "cluster_step": int(resp.cluster_step),
        }

    async def stall_disk(
        self,
        node: str,
        *,
        duration_ms: Optional[int] = None,
        duration_us: Optional[int] = None,
        duration_ns: Optional[int] = None,
    ) -> Dict[str, Any]:
        """Deterministically stalls ``virtio-blk`` completions on ``node`` until ``until_ns``."""
        req = cluster_pb2.StallDiskRequest(node=node)
        if duration_ms is not None:
            req.duration_ms = int(duration_ms)
        if duration_us is not None:
            req.duration_us = int(duration_us)
        if duration_ns is not None:
            req.duration_ns = int(duration_ns)
        resp = await self._grpc.invoke(lambda s: s.StallDisk(req))
        return {
            "cluster_ns": int(resp.cluster_ns),
            "cluster_step": int(resp.cluster_step),
            "until_ns": int(resp.until_ns),
        }

    async def unstall_disk(self, node: str) -> Dict[str, Any]:
        """Immediately clears an active disk stall on ``node`` and drains queued I/O."""
        resp = await self._grpc.invoke(
            lambda s: s.UnstallDisk(cluster_pb2.NodeRequest(node=node))
        )
        return {
            "cluster_ns": int(resp.cluster_ns),
            "cluster_step": int(resp.cluster_step),
        }

    async def set_disk_error(
        self,
        node: str,
        io_error_ppm: int,
        *,
        duration_ms: Optional[int] = None,
        duration_us: Optional[int] = None,
        duration_ns: Optional[int] = None,
    ) -> Dict[str, Any]:
        """Injects a bounded transient ``EIO`` burst on ``node``'s virtual disk."""
        req = cluster_pb2.SetDiskErrorRequest(
            node=node, io_error_ppm=int(io_error_ppm)
        )
        if duration_ms is not None:
            req.duration_ms = int(duration_ms)
        if duration_us is not None:
            req.duration_us = int(duration_us)
        if duration_ns is not None:
            req.duration_ns = int(duration_ns)
        resp = await self._grpc.invoke(lambda s: s.SetDiskError(req))
        return {
            "cluster_ns": int(resp.cluster_ns),
            "cluster_step": int(resp.cluster_step),
            "until_ns": int(resp.until_ns),
        }

    async def clog_link(
        self,
        src: str,
        dst: str,
        *,
        duration_ms: Optional[int] = None,
        duration_us: Optional[int] = None,
        duration_ns: Optional[int] = None,
        bidirectional: bool = True,
    ) -> Dict[str, Any]:
        req = cluster_pb2.ClogLinkRequest(
            **{"from": src, "to": dst, "bidirectional": bool(bidirectional)}
        )
        if duration_ms is not None:
            req.duration_ms = int(duration_ms)
        if duration_us is not None:
            req.duration_us = int(duration_us)
        if duration_ns is not None:
            req.duration_ns = int(duration_ns)
        resp = await self._grpc.invoke(lambda s: s.ClogLink(req))
        return {
            "cluster_ns": int(resp.cluster_ns),
            "cluster_step": int(resp.cluster_step),
            "until_ns": int(resp.until_ns),
        }

    async def unclog_link(
        self, src: str, dst: str, *, bidirectional: bool = True
    ) -> Dict[str, Any]:
        req = cluster_pb2.UnclogLinkRequest(
            **{"from": src, "to": dst, "bidirectional": bool(bidirectional)}
        )
        resp = await self._grpc.invoke(lambda s: s.UnclogLink(req))
        return {
            "cluster_ns": int(resp.cluster_ns),
            "cluster_step": int(resp.cluster_step),
        }

    async def clog_node(
        self,
        node: str,
        *,
        duration_ms: Optional[int] = None,
        duration_us: Optional[int] = None,
        duration_ns: Optional[int] = None,
        mode: str = "all",
    ) -> Dict[str, Any]:
        req = cluster_pb2.ClogNodeRequest(node=node, mode=mode)
        if duration_ms is not None:
            req.duration_ms = int(duration_ms)
        if duration_us is not None:
            req.duration_us = int(duration_us)
        if duration_ns is not None:
            req.duration_ns = int(duration_ns)
        resp = await self._grpc.invoke(lambda s: s.ClogNode(req))
        return {
            "cluster_ns": int(resp.cluster_ns),
            "cluster_step": int(resp.cluster_step),
            "until_ns": int(resp.until_ns),
        }

    async def unclog(self, node: Optional[str] = None) -> Dict[str, Any]:
        req = cluster_pb2.OptionalNodeRequest()
        if node is not None:
            req.node = node
        resp = await self._grpc.invoke(lambda s: s.Unclog(req))
        return {
            "cluster_ns": int(resp.cluster_ns),
            "cluster_step": int(resp.cluster_step),
        }

    async def pause(self, node: str) -> Dict[str, Any]:
        resp = await self._grpc.invoke(
            lambda s: s.Pause(cluster_pb2.NodeRequest(node=node))
        )
        return {
            "cluster_ns": int(resp.cluster_ns),
            "cluster_step": int(resp.cluster_step),
        }

    async def resume(self, node: str) -> Dict[str, Any]:
        resp = await self._grpc.invoke(
            lambda s: s.Resume(cluster_pb2.NodeRequest(node=node))
        )
        return {
            "cluster_ns": int(resp.cluster_ns),
            "cluster_step": int(resp.cluster_step),
        }

    async def step_clock(
        self,
        node: str,
        *,
        delta_ms: Optional[int] = None,
        delta_us: Optional[int] = None,
        delta_ns: Optional[int] = None,
    ) -> Dict[str, Any]:
        req = cluster_pb2.StepClockRequest(node=node)
        if delta_ms is not None:
            req.delta_ms = int(delta_ms)
        if delta_us is not None:
            req.delta_us = int(delta_us)
        if delta_ns is not None:
            req.delta_ns = int(delta_ns)
        resp = await self._grpc.invoke(lambda s: s.StepClock(req))
        return {
            "cluster_ns": int(resp.cluster_ns),
            "cluster_step": int(resp.cluster_step),
        }

    async def set_clock_drift(self, node: str, drift_ppm: int) -> Dict[str, Any]:
        resp = await self._grpc.invoke(
            lambda s: s.SetClockDrift(
                cluster_pb2.SetClockDriftRequest(
                    node=node, drift_ppm=int(drift_ppm)
                )
            )
        )
        return {
            "cluster_ns": int(resp.cluster_ns),
            "cluster_step": int(resp.cluster_step),
        }

    async def set_nemesis(self, enabled: bool) -> Dict[str, Any]:
        resp = await self._grpc.invoke(
            lambda s: s.SetNemesis(
                cluster_pb2.ToggleRequest(enabled=bool(enabled))
            )
        )
        return {
            "cluster_ns": int(resp.cluster_ns),
            "cluster_step": int(resp.cluster_step),
            "nemesis_enabled": bool(resp.enabled),
        }

    async def set_buggify(self, enabled: bool) -> Dict[str, Any]:
        resp = await self._grpc.invoke(
            lambda s: s.SetBuggify(
                cluster_pb2.ToggleRequest(enabled=bool(enabled))
            )
        )
        return {
            "cluster_ns": int(resp.cluster_ns),
            "cluster_step": int(resp.cluster_step),
            "buggify_enabled": bool(resp.enabled),
        }

    async def probes(self, cluster: Optional[str] = None) -> Dict[str, int]:
        req = cluster_pb2.OptionalClusterRequest()
        resolved_cluster = self._resolve_cluster(cluster)
        if resolved_cluster is not None:
            req.cluster = resolved_cluster
        resp = await self._grpc.invoke(lambda s: s.Probes(req))
        return {str(k): int(v) for k, v in resp.probes.items()}

    async def buggify_sites(self, cluster: Optional[str] = None) -> Dict[str, bool]:
        req = cluster_pb2.OptionalClusterRequest()
        resolved_cluster = self._resolve_cluster(cluster)
        if resolved_cluster is not None:
            req.cluster = resolved_cluster
        resp = await self._grpc.invoke(lambda s: s.BuggifySites(req))
        return {str(k): bool(v) for k, v in resp.sites.items()}

    async def coverage(self, node: Optional[str] = None) -> Dict[str, Any]:
        """Every node's coverage so far (or ``node``'s), read straight from its
        coverage region with no exit: ``{name: {"probes", "buggify_sites",
        "buggify", "features", "edges_taken", "modules", "stats"}}``, where
        ``probes`` maps each probe hit to its exact count and ``modules`` lists
        each instrumented module's ``{"key", "edges", "taken"}``."""
        req = cluster_pb2.OptionalNodeRequest()
        if node is not None:
            req.node = node
        resp = await self._grpc.invoke(lambda s: s.Coverage(req))
        return json.loads(resp.json)["nodes"]

    async def nodes_in(
        self,
        *,
        zone: Optional[str] = None,
        rack: Optional[str] = None,
        dc: Optional[str] = None,
    ) -> List[str]:
        if self._started:
            nodes_info = (await self.status()).get("nodes", [])
        else:
            nodes_info = self._nodes
        out: List[str] = []
        for n in nodes_info:
            if zone is not None and n.get("zone") != zone:
                continue
            if rack is not None and n.get("rack") != rack:
                continue
            if dc is not None and n.get("dc") != dc:
                continue
            out.append(str(n["name"]))
        return out

    async def partition_zone(
        self, zone: str, *, symmetric: bool = True
    ) -> Dict[str, Any]:
        members = await self.nodes_in(zone=zone)
        if not members:
            raise ClusterError(f"no nodes in zone {zone!r}")
        return await self.partition(members, None, symmetric=symmetric)

    async def crash_zone(self, zone: str) -> List[Dict[str, Any]]:
        members = await self.nodes_in(zone=zone)
        if not members:
            raise ClusterError(f"no nodes in zone {zone!r}")
        return [await self.crash(name) for name in members]

    async def restart_zone(self, zone: str) -> List[Dict[str, Any]]:
        members = await self.nodes_in(zone=zone)
        if not members:
            raise ClusterError(f"no nodes in zone {zone!r}")
        return [await self.restart(name) for name in members]

    async def pause_zone(self, zone: str) -> List[Dict[str, Any]]:
        members = await self.nodes_in(zone=zone)
        if not members:
            raise ClusterError(f"no nodes in zone {zone!r}")
        return [await self.pause(name) for name in members]

    async def resume_zone(self, zone: str) -> List[Dict[str, Any]]:
        members = await self.nodes_in(zone=zone)
        if not members:
            raise ClusterError(f"no nodes in zone {zone!r}")
        return [await self.resume(name) for name in members]

    async def send_input(self, node: str, data: Union[str, bytes]) -> Dict[str, Any]:
        raw = data if isinstance(data, bytes) else data.encode("utf-8")
        resp = await self._grpc.invoke(
            lambda s: s.SendInput(
                cluster_pb2.SendInputRequest(node=node, data=raw)
            )
        )
        return {
            "cluster_ns": int(resp.cluster_ns),
            "cluster_step": int(resp.cluster_step),
        }

    async def send_hid(
        self, node: str, events: Sequence[Tuple[int, int, int]]
    ) -> Dict[str, Any]:
        msgs = [
            cluster_pb2.HidEventMsg(
                event_type=int(t), code=int(c), value=int(v)
            )
            for t, c, v in events
        ]
        resp = await self._grpc.invoke(
            lambda s: s.SendHid(
                cluster_pb2.SendHidRequest(node=node, events=msgs)
            )
        )
        return {
            "cluster_ns": int(resp.cluster_ns),
            "cluster_step": int(resp.cluster_step),
        }

    async def mount_files(
        self,
        node: str,
        mounts: Sequence[
            Union[
                Tuple[Union[str, os.PathLike[str]], str],
                Dict[str, Any],
            ]
        ],
    ) -> Dict[str, Any]:
        """Deterministically replaces a node's read-only ``virtio-fs`` ``/files``
        mount bundle (recorded as ``FaultKind::MountFiles`` for replay)."""
        msgs = []
        for m in mounts:
            if isinstance(m, tuple):
                src, dst = m
                msgs.append(
                    cluster_pb2.HostMountMsg(
                        source=self._host_path(src),
                        target=str(dst),
                        read_only=True,
                    )
                )
            else:
                msgs.append(
                    cluster_pb2.HostMountMsg(
                        source=self._host_path(m["source"]),
                        target=str(m["target"]),
                        read_only=bool(m.get("read_only", True)),
                    )
                )
        resp = await self._grpc.invoke(
            lambda s: s.MountFiles(
                cluster_pb2.MountFilesRequest(node=node, mounts=msgs)
            )
        )
        return {
            "cluster_ns": int(resp.cluster_ns),
            "cluster_step": int(resp.cluster_step),
        }

    async def mouse_move(
        self, node: str, x: int, y: int, *, width: int = 1280, height: int = 720
    ) -> Dict[str, Any]:
        return await self.send_hid(
            node, hid.abs_move_events(x, y, width=width, height=height)
        )

    async def click(
        self,
        node: str,
        x: int,
        y: int,
        *,
        button: str = "left",
        width: int = 1280,
        height: int = 720,
        move_ms: int = 20,
        hold_ms: int = 30,
    ) -> Dict[str, Any]:
        btn = hid.button_code(button)
        await self.mouse_move(node, x, y, width=width, height=height)
        if move_ms > 0:
            await self.advance(ms=move_ms)
        await self.send_hid(
            node, [(hid.EV_KEY, btn, 1), (hid.EV_SYN, hid.SYN_REPORT, 0)]
        )
        if hold_ms > 0:
            await self.advance(ms=hold_ms)
        return await self.send_hid(
            node, [(hid.EV_KEY, btn, 0), (hid.EV_SYN, hid.SYN_REPORT, 0)]
        )

    async def key(
        self, node: str, key_name: str, *, hold_ms: int = 20
    ) -> Dict[str, Any]:
        code = hid.key_code(key_name)
        await self.send_hid(
            node, [(hid.EV_KEY, code, 1), (hid.EV_SYN, hid.SYN_REPORT, 0)]
        )
        if hold_ms > 0:
            await self.advance(ms=hold_ms)
        return await self.send_hid(
            node, [(hid.EV_KEY, code, 0), (hid.EV_SYN, hid.SYN_REPORT, 0)]
        )

    async def type_text(self, node: str, text: str, *, delay_ms: int = 15) -> None:
        for ch in text:
            press, release = hid.char_press_release(ch)
            await self.send_hid(node, press)
            if delay_ms > 0:
                await self.advance(ms=delay_ms)
            await self.send_hid(node, release)
            if delay_ms > 0:
                await self.advance(ms=delay_ms)

    async def logs(
        self,
        node: str,
        *,
        stream: str = "output",
        since: int = 0,
        step: Optional[int] = None,
        cluster: Optional[str] = None,
    ) -> Dict[str, Any]:
        req = cluster_pb2.LogsRequest(
            node=node, stream=stream, since=int(since)
        )
        if step is not None:
            req.step = int(step)
        resolved_cluster = self._resolve_cluster(cluster)
        if resolved_cluster is not None:
            req.cluster = resolved_cluster
        resp = await self._grpc.invoke(lambda s: s.Logs(req))
        return {"lines": list(resp.lines), "next_offset": int(resp.next_offset)}

    async def net_events(
        self,
        *,
        since: int = 0,
        node: Optional[str] = None,
        faults: bool = False,
        drops: bool = False,
        from_ms: Optional[int] = None,
        to_ms: Optional[int] = None,
        cluster: Optional[str] = None,
    ) -> Dict[str, Any]:
        req = cluster_pb2.NetEventsRequest(
            since=int(since), faults=bool(faults), drops=bool(drops)
        )
        if node is not None:
            req.node = node
        if from_ms is not None:
            req.from_ms = int(from_ms)
        if to_ms is not None:
            req.to_ms = int(to_ms)
        resolved_cluster = self._resolve_cluster(cluster)
        if resolved_cluster is not None:
            req.cluster = resolved_cluster
        resp = await self._grpc.invoke(lambda s: s.NetEvents(req))
        return json.loads(resp.json)

    async def ps(
        self,
        node: str,
        *,
        step: Optional[int] = None,
        all: bool = False,
        cluster: Optional[str] = None,
    ) -> Dict[str, Any]:
        req = cluster_pb2.PsRequest(node=node, all=bool(all))
        if step is not None:
            req.step = int(step)
        resolved_cluster = self._resolve_cluster(cluster)
        if resolved_cluster is not None:
            req.cluster = resolved_cluster
        resp = await self._grpc.invoke(lambda s: s.Ps(req))
        return json.loads(resp.json)

    async def events(
        self,
        node: str,
        *,
        from_step: Optional[int] = None,
        to_step: Optional[int] = None,
        cluster: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        req = cluster_pb2.EventsRequest(node=node)
        if from_step is not None:
            req.from_step = int(from_step)
        if to_step is not None:
            req.to_step = int(to_step)
        resolved_cluster = self._resolve_cluster(cluster)
        if resolved_cluster is not None:
            req.cluster = resolved_cluster
        resp = await self._grpc.invoke(lambda s: s.Events(req))
        return list(json.loads(resp.json).get("events", []))

    async def cat_bytes(
        self,
        node: str,
        path: str,
        *,
        pid: Optional[int] = None,
        step: Optional[int] = None,
        cluster: Optional[str] = None,
    ) -> bytes:
        req = cluster_pb2.CatRequest(node=node, path=path)
        if pid is not None:
            req.pid = int(pid)
        if step is not None:
            req.step = int(step)
        resolved_cluster = self._resolve_cluster(cluster)
        if resolved_cluster is not None:
            req.cluster = resolved_cluster
        resp = await self._grpc.invoke(lambda s: s.Cat(req))
        if not resp.found:
            raise FileNotFoundError(resp.error or f"{node}:{path} not found")
        return bytes(resp.content)

    async def cat(
        self,
        node: str,
        path: str,
        *,
        pid: Optional[int] = None,
        step: Optional[int] = None,
        cluster: Optional[str] = None,
    ) -> str:
        return (
            await self.cat_bytes(node, path, pid=pid, step=step, cluster=cluster)
        ).decode("utf-8", errors="replace")

    async def cat_to_file(
        self,
        node: str,
        path: str,
        out_path: Union[str, os.PathLike[str]],
        *,
        pid: Optional[int] = None,
        step: Optional[int] = None,
        cluster: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Writes guest file ``path`` directly to ``out_path`` on disk."""
        req = cluster_pb2.CatRequest(
            node=node, path=path, out_path=self._host_path(out_path)
        )
        if pid is not None:
            req.pid = int(pid)
        if step is not None:
            req.step = int(step)
        resolved_cluster = self._resolve_cluster(cluster)
        if resolved_cluster is not None:
            req.cluster = resolved_cluster
        resp = await self._grpc.invoke(lambda s: s.Cat(req))
        if not resp.found:
            raise FileNotFoundError(resp.error or f"{node}:{path} not found")
        return {
            "found": True,
            "path": resp.path,
            "bytes": int(resp.bytes_written),
        }

    async def files(
        self,
        node: str,
        path: str,
        *,
        pid: Optional[int] = None,
        step: Optional[int] = None,
        cluster: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        req = cluster_pb2.FilesRequest(node=node, path=path)
        if pid is not None:
            req.pid = int(pid)
        if step is not None:
            req.step = int(step)
        resolved_cluster = self._resolve_cluster(cluster)
        if resolved_cluster is not None:
            req.cluster = resolved_cluster
        resp = await self._grpc.invoke(lambda s: s.Files(req))
        res = json.loads(resp.json)
        if not res.get("found"):
            raise FileNotFoundError(res.get("error") or f"{node}:{path} not found")
        return res["entries"]

    async def screenshot(
        self,
        node: str,
        path: Union[str, os.PathLike[str]],
        *,
        timestamp: bool = False,
        show_input: bool = False,
    ) -> Dict[str, Any]:
        """Captures ``node``'s live framebuffer directly to ``path`` on disk."""
        req = cluster_pb2.ScreenshotRequest(
            node=node,
            path=self._host_path(path),
            timestamp=bool(timestamp),
            show_input=bool(show_input),
        )
        resp = await self._grpc.invoke(lambda s: s.Screenshot(req))
        return json.loads(resp.json)

    async def export_video(
        self,
        node: str,
        path: Union[str, os.PathLike[str]],
        *,
        fps: int = 30,
        from_ms: Optional[int] = None,
        to_ms: Optional[int] = None,
        timestamp: bool = False,
        show_input: bool = False,
        cluster: Optional[str] = None,
    ) -> Dict[str, Any]:
        req = cluster_pb2.ExportVideoRequest(
            node=node,
            path=self._host_path(path),
            fps=int(fps),
            timestamp=bool(timestamp),
            show_input=bool(show_input),
        )
        if from_ms is not None:
            req.from_ms = int(from_ms)
        if to_ms is not None:
            req.to_ms = int(to_ms)
        resolved_cluster = self._resolve_cluster(cluster)
        if resolved_cluster is not None:
            req.cluster = resolved_cluster
        resp = await self._grpc.invoke(lambda s: s.ExportVideo(req))
        return json.loads(resp.json)

    async def export_frames(
        self,
        node: str,
        *,
        fps: int = 10,
        max_width: int = 480,
        show_input: bool = True,
        cluster: Optional[str] = None,
    ) -> Dict[str, Any]:
        req = cluster_pb2.ExportFramesRequest(
            node=node,
            fps=int(fps),
            max_width=int(max_width),
            show_input=bool(show_input),
        )
        resolved_cluster = self._resolve_cluster(cluster)
        if resolved_cluster is not None:
            req.cluster = resolved_cluster
        resp = await self._grpc.invoke(lambda s: s.ExportFrames(req))
        return json.loads(resp.json)

    async def inspect_start(
        self,
        forward: Sequence[
            Union[Tuple[str, int], Tuple[str, int, int], Dict[str, Any]]
        ] = (),
        *,
        at_ms: int = 0,
        cluster: Optional[str] = None,
        bind: str = "127.0.0.1",
        keep_alive: bool = False,
    ) -> Dict[str, Any]:
        """Opens a read-only in-memory fork of a recorded cluster at ``at_ms``."""
        req = cluster_pb2.OpenInspectionRequest(
            at_ms=int(at_ms),
            forwards=[_normalize_forward_spec(f) for f in forward],
            bind=bind,
            keep_alive=bool(keep_alive),
        )
        resolved_cluster = self._resolve_cluster(cluster)
        if resolved_cluster is not None:
            req.cluster = resolved_cluster
        resp = await self._grpc.invoke(lambda s: s.OpenInspection(req))
        return {
            "id": int(resp.id),
            "cluster": resp.cluster,
            "at_ms": int(resp.at_ms),
            "read_only_fork": bool(resp.read_only_fork),
            "nodes": list(resp.nodes),
            "forwards": [_bound_forward_to_dict(f) for f in resp.forwards],
        }

    async def inspect_stop(self, inspect_id: int) -> Dict[str, Any]:
        """Stops an active read-only inspection fork started by :meth:`inspect_start`."""
        resp = await self._grpc.invoke(
            lambda s: s.CloseInspection(
                cluster_pb2.CloseInspectionRequest(id=int(inspect_id))
            )
        )
        return {"id": int(resp.id), "stopped": bool(resp.stopped)}

    def inspect_session(
        self,
        cluster: Optional[str] = None,
        *,
        at_ms: int = 0,
        forward: Sequence[
            Union[Tuple[str, int], Tuple[str, int, int], Dict[str, Any]]
        ] = (),
        bind: str = "127.0.0.1",
        keep_alive: bool = False,
    ) -> ClusterInspection:
        """Opens a read-only inspection fork reusing this controller's gRPC connection."""
        return ClusterInspection(
            cluster=self._resolve_cluster(cluster),
            at_ms=at_ms,
            forward=forward,
            bind=bind,
            keep_alive=keep_alive,
            grpc_client=self._grpc,
        )

    @classmethod
    def inspect(
        cls,
        cluster: str,
        *,
        at_ms: int = 0,
        forward: Sequence[
            Union[Tuple[str, int], Tuple[str, int, int], Dict[str, Any]]
        ] = (),
        bind: str = "127.0.0.1",
        keep_alive: bool = False,
        falsim_bin: Optional[str] = None,
        target: Optional[str] = None,
        socket_path: Optional[str] = None,
    ) -> ClusterInspection:
        """Standalone async context manager that opens a read-only in-memory
        fork of a recorded cluster at ``at_ms`` for network inspection.

        Zero-port Python stream example (no local TCP port needed)::

            async with Cluster.inspect(cluster_id, at_ms=5500) as session:
                reader, writer = await session.open_connection("svc", 2222)
                banner = await reader.readline()

        Playwright CDP example (ephemeral local proxy over the gRPC tunnel)::

            async with Cluster.inspect(cluster_id, at_ms=5500) as session:
                async with session.local_proxy("desktop", 9222) as cdp:
                    browser = await playwright.chromium.connect_over_cdp(cdp.url)
        """
        return ClusterInspection(
            cluster=cluster,
            at_ms=at_ms,
            forward=forward,
            bind=bind,
            keep_alive=keep_alive,
            falsim_bin=falsim_bin,
            target=target,
            socket_path=socket_path,
        )

    async def export_pcap(
        self,
        path: Union[str, os.PathLike[str]],
        *,
        node: Optional[str] = None,
        from_ms: Optional[int] = None,
        to_ms: Optional[int] = None,
        cluster: Optional[str] = None,
    ) -> Dict[str, Any]:
        req = cluster_pb2.ExportPcapRequest(path=self._host_path(path))
        if node is not None:
            req.node = node
        if from_ms is not None:
            req.from_ms = int(from_ms)
        if to_ms is not None:
            req.to_ms = int(to_ms)
        resolved_cluster = self._resolve_cluster(cluster)
        if resolved_cluster is not None:
            req.cluster = resolved_cluster
        resp = await self._grpc.invoke(lambda s: s.ExportPcap(req))
        return json.loads(resp.json)

    async def run_spec(
        self,
        path: Optional[Union[str, os.PathLike[str]]] = None,
        *,
        seed: Optional[int] = None,
        schedule: Optional[int] = None,
        epoch: Optional[int] = None,
        mem_mib: Optional[int] = None,
        cores: Optional[int] = None,
        max_virtual_ms: Optional[int] = None,
        nemesis_enabled: Optional[bool] = None,
        buggify: Optional[bool] = None,
        keyframes: Optional[bool] = None,
        echo: bool = False,
        wall_timeout_ms: Optional[int] = None,
        fork_cache_dir: Optional[Union[str, os.PathLike[str]]] = None,
        fork_cache_key: Optional[str] = None,
        fork_workers: Optional[int] = None,
        no_cache: bool = False,
        no_leaf_cache: bool = False,
        fresh_seed: Optional[int] = None,
        backend: Optional[str] = None,
        hotbed_url: Optional[str] = None,
        hotbed_override: Optional[Dict[str, Optional[Union[str, Dict[str, Any]]]]] = None,
        arch: Optional[str] = None,
        node: Optional[str] = None,
        mem_bytes: Optional[int] = None,
        cpus: Optional[int] = None,
        timeout_seconds: Optional[int] = None,
        on_started: Optional[Callable[[Dict[str, Any]], Any]] = None,
        on_progress: Optional[Callable[[Dict[str, Any]], Any]] = None,
        forward_progress: Union[bool, Dict[str, Any]] = False,
    ) -> Dict[str, Any]:
        effective_backend = resolve_backend(
            backend if backend is not None else getattr(self, "_backend", None)
        )
        if effective_backend == "hotbed":
            if (
                fork_cache_dir is not None
                or fork_cache_key is not None
                or fork_workers is not None
                or no_cache
                or no_leaf_cache
                or fresh_seed is not None
            ):
                raise ClusterError(
                    "fork_cache_dir, fork_cache_key, fork_workers, no_cache, no_leaf_cache, "
                    "and fresh_seed are not yet supported with backend='hotbed'; use backend='local'"
                )
            if path is not None:
                with open(path, "r", encoding="utf-8") as fh:
                    spec_dict = json.load(fh)
            else:
                spec_dict = self.to_spec(
                    mem_mib=mem_mib, cores=cores, max_virtual_ms=max_virtual_ms
                )
            for node_entry in spec_dict.get("nodes", []):
                if isinstance(node_entry, dict) and node_entry.get("mounts"):
                    raise ClusterError(
                        "local host `mounts` are not supported with backend='hotbed'; "
                        "use backend='local'"
                    )
            opts: Dict[str, Any] = {}
            if seed is not None:
                opts["seed"] = int(seed)
            if schedule is not None:
                opts["schedule"] = int(schedule)
            if epoch is not None:
                opts["epoch"] = int(epoch)
            if mem_mib is not None:
                opts["mem_mib"] = int(mem_mib)
            if cores is not None:
                opts["cores"] = int(cores)
            if max_virtual_ms is not None:
                opts["max_virtual_ms"] = int(max_virtual_ms)
            if nemesis_enabled is not None:
                opts["nemesis_enabled"] = bool(nemesis_enabled)
            if buggify is not None:
                opts["buggify"] = bool(buggify)
            if keyframes is not None:
                opts["keyframes"] = bool(keyframes)
            if wall_timeout_ms is not None:
                opts["wall_timeout_ms"] = int(wall_timeout_ms)
            hb = HotbedBackend(
                hotbed_url if hotbed_url is not None else getattr(self, "_hotbed_url", None)
            )
            res = await hb.run(
                spec_dict,
                opts,
                arch=arch,
                node=node,
                mem_bytes=(
                    mem_bytes
                    if mem_bytes is not None
                    else estimate_hotbed_mem_bytes(spec_dict, 1)
                ),
                cpus=cpus if cpus is not None else 1,
                timeout_seconds=timeout_seconds,
                override=hotbed_override,
                on_started=on_started,
                on_progress=on_progress,
                forward_progress=forward_progress,
            )
            self._finished = True
            self.result = res
            return res

        if path is None:
            raise ValueError("run_spec requires path when using the local backend")
        req = cluster_pb2.RunSpecRequest(path=self._host_path(path), echo=bool(echo))
        if seed is not None:
            req.seed = int(seed)
        if schedule is not None:
            req.schedule = int(schedule)
        if epoch is not None:
            req.epoch = int(epoch)
        if mem_mib is not None:
            req.mem_mib = int(mem_mib)
        if cores is not None:
            req.cores = int(cores)
        if max_virtual_ms is not None:
            req.max_virtual_ms = int(max_virtual_ms)
        if nemesis_enabled is not None:
            req.nemesis_enabled = bool(nemesis_enabled)
        if buggify is not None:
            req.buggify = bool(buggify)
        if keyframes is not None:
            req.keyframes = bool(keyframes)
        if wall_timeout_ms is not None:
            req.wall_timeout_ms = int(wall_timeout_ms)
        if fork_cache_dir is not None:
            req.fork_cache_dir = self._host_path(fork_cache_dir)
        if fork_cache_key is not None:
            req.fork_cache_key = fork_cache_key
        if fork_workers is not None:
            req.fork_workers = int(fork_workers)
        if no_cache:
            req.no_cache = True
        if no_leaf_cache:
            req.no_leaf_cache = True
        if fresh_seed is not None:
            req.fresh_seed = int(fresh_seed)
        resp = await self._grpc.invoke(lambda s: s.RunSpec(req))
        res = json.loads(resp.json)
        self._finished = True
        self.result = res
        return res

    async def pull(
        self,
        *,
        spec_path: Optional[Union[str, os.PathLike[str]]] = None,
        images: Sequence[str] = (),
    ) -> List[Dict[str, Any]]:
        """Pre-pulls and caches OCI/Docker images from a spec/Compose file or image references."""
        if spec_path is None and not images:
            raise ValueError("pull requires spec_path or at least one image reference")
        req = cluster_pb2.PullImagesRequest(
            images=[self._oci_image_ref(img) for img in images]
        )
        if spec_path is not None:
            req.spec_path = self._host_path(spec_path)
        resp = await self._grpc.invoke(lambda s: s.PullImages(req))
        return list(json.loads(resp.json).get("images", []))

    async def from_compose(
        self,
        path: Union[str, os.PathLike[str]],
        *,
        output: Optional[Union[str, os.PathLike[str]]] = None,
    ) -> Dict[str, Any]:
        """Converts a `docker-compose.yml` / `compose.yaml` file into a Falsim JSON cluster spec."""
        req = cluster_pb2.FromComposeRequest(path=self._host_path(path))
        if output is not None:
            req.out_path = self._host_path(output)
        resp = await self._grpc.invoke(lambda s: s.FromCompose(req))
        return json.loads(resp.json)

    def _apply_spec(
        self,
        spec: Dict[str, Any],
        *,
        base_dir: str = "",
    ) -> Dict[str, NodeHandle]:
        """Validates and stages a parsed ``ClusterSpecFile`` dict before committing."""
        if self._started:
            raise ClusterError("cannot load a cluster spec after cluster has started")
        if not isinstance(spec, dict):
            raise ClusterError("cluster spec must be a JSON object")
        raw_nodes = spec.get("nodes")
        if not isinstance(raw_nodes, list) or not raw_nodes:
            raise ClusterError("cluster spec defines no nodes")

        staged_nodes: List[Dict[str, Any]] = []
        seen_names: set[str] = set()
        for raw_node in raw_nodes:
            if not isinstance(raw_node, dict):
                raise ClusterError("each cluster spec node must be an object")
            node_name = raw_node.get("name")
            if not isinstance(node_name, str) or not node_name.strip():
                raise ClusterError("each cluster spec node must have a non-empty name")
            if node_name in seen_names:
                raise ClusterError(f"duplicate node name {node_name!r} in cluster spec")
            seen_names.add(node_name)

            node = {k: v for k, v in raw_node.items() if v is not None}
            if base_dir:
                if isinstance(node.get("image"), str):
                    node["image"] = _rebase_oci_image_ref(node["image"], base_dir)
                if isinstance(node.get("build"), dict):
                    build_copy = dict(node["build"])
                    if isinstance(build_copy.get("context"), str):
                        build_copy["context"] = _rebase_relative_path(
                            build_copy["context"], base_dir
                        )
                    node["build"] = build_copy
                if isinstance(node.get("root"), str):
                    node["root"] = _rebase_relative_path(node["root"], base_dir)
                if isinstance(node.get("disk_image"), str):
                    node["disk_image"] = _rebase_relative_path(
                        node["disk_image"], base_dir
                    )
                if isinstance(node.get("mounts"), list):
                    rebased_mounts: List[Dict[str, Any]] = []
                    for m in node["mounts"]:
                        if isinstance(m, dict):
                            mc = dict(m)
                            if isinstance(mc.get("source"), str):
                                mc["source"] = _rebase_relative_path(
                                    mc["source"], base_dir
                                )
                            rebased_mounts.append(mc)
                        else:
                            rebased_mounts.append(m)
                    node["mounts"] = rebased_mounts
            staged_nodes.append(node)

        staged_name = (
            spec["name"]
            if isinstance(spec.get("name"), str) and spec["name"].strip()
            else self.name
        )
        staged_mem_mib = (
            int(spec["mem_mib"]) if spec.get("mem_mib") is not None else self._mem_mib
        )
        staged_cores = (
            int(spec["cores"]) if spec.get("cores") is not None else self._cores
        )
        staged_stop_when = (
            str(spec["stop_when"])
            if spec.get("stop_when") is not None
            else self._stop_when
        )
        staged_max_virtual_ms = (
            int(spec["max_virtual_ms"])
            if spec.get("max_virtual_ms") is not None
            else self._max_virtual_ms
        )
        staged_slice_us = (
            int(spec["slice_us"])
            if spec.get("slice_us") is not None
            else self._slice_us
        )
        if spec.get("sched_fuzz_ppm") is not None:
            staged_sched_fuzz_ppm = int(spec["sched_fuzz_ppm"])
            if not (0 <= staged_sched_fuzz_ppm <= 1_000_000):
                raise ClusterError(
                    f"sched_fuzz_ppm ({staged_sched_fuzz_ppm}) must be in 0..=1_000_000"
                )
        else:
            staged_sched_fuzz_ppm = getattr(self, "_default_sched_fuzz_ppm", 0)
        staged_packages = (
            list(spec["packages"])
            if isinstance(spec.get("packages"), list)
            else list(self._packages)
        )
        staged_faults = (
            list(spec["faults"])
            if isinstance(spec.get("faults"), list)
            else list(self._faults)
        )
        staged_nemesis = (
            spec["nemesis"] if spec.get("nemesis") is not None else self._nemesis
        )
        staged_trigger_probes = (
            [str(p) for p in spec["trigger_probes"]]
            if isinstance(spec.get("trigger_probes"), list)
            else list(getattr(self, "_default_trigger_probes", ()))
        )
        staged_ebpf = (
            normalize_ebpf_specs(spec["ebpf"])
            if isinstance(spec.get("ebpf"), list)
            else list(getattr(self, "_default_ebpf", ()))
        )
        raw_corpus_in = spec.get("corpus_in")
        if isinstance(raw_corpus_in, str) and raw_corpus_in.strip():
            staged_corpus_in: Optional[str] = (
                _rebase_relative_path(raw_corpus_in, base_dir)
                if base_dir
                else raw_corpus_in
            )
        else:
            staged_corpus_in = None
        raw_corpus_out = spec.get("corpus_out")
        if isinstance(raw_corpus_out, str) and raw_corpus_out.strip():
            staged_corpus_out: Optional[str] = (
                _rebase_relative_path(raw_corpus_out, base_dir)
                if base_dir
                else raw_corpus_out
            )
        else:
            staged_corpus_out = None

        staged_network = dict(self._network)
        staged_links = list(self._links)
        raw_network = spec.get("network")
        if isinstance(raw_network, dict):
            if raw_network.get("subnet") is not None:
                staged_network["subnet"] = raw_network["subnet"]
            if raw_network.get("latency_us") is not None:
                staged_network.pop("latency_ms", None)
                staged_network["latency_us"] = int(raw_network["latency_us"])
            elif raw_network.get("latency_ms") is not None:
                staged_network.pop("latency_us", None)
                staged_network["latency_ms"] = int(raw_network["latency_ms"])
            if raw_network.get("jitter_us") is not None:
                staged_network.pop("jitter_ms", None)
                staged_network["jitter_us"] = int(raw_network["jitter_us"])
            elif raw_network.get("jitter_ms") is not None:
                staged_network.pop("jitter_us", None)
                staged_network["jitter_ms"] = int(raw_network["jitter_ms"])
            if raw_network.get("drop_ppm") is not None:
                staged_network["drop_ppm"] = int(raw_network["drop_ppm"])
            if raw_network.get("duplicate_ppm") is not None:
                staged_network["duplicate_ppm"] = int(raw_network["duplicate_ppm"])
            if isinstance(raw_network.get("links"), list):
                staged_links = [dict(link) for link in raw_network["links"]]

        # Infallible commit after all validation and path rebasing succeed.
        self.name = staged_name
        self._mem_mib = staged_mem_mib
        self._cores = staged_cores
        self._stop_when = staged_stop_when
        self._max_virtual_ms = staged_max_virtual_ms
        self._slice_us = staged_slice_us
        self._sched_fuzz_ppm = staged_sched_fuzz_ppm
        self._packages = staged_packages
        self._faults = staged_faults
        self._nemesis = staged_nemesis
        self._trigger_probes = staged_trigger_probes
        self._ebpf = staged_ebpf
        self._corpus_in = staged_corpus_in
        self._corpus_out = staged_corpus_out
        self._network = staged_network
        self._links = staged_links
        self._nodes = staged_nodes
        return {node["name"]: NodeHandle(self, node["name"]) for node in staged_nodes}

    async def load_compose(
        self,
        path: Union[str, os.PathLike[str]],
        *,
        name: Optional[str] = None,
    ) -> Dict[str, NodeHandle]:
        """Loads a `docker-compose.yml` / `compose.yaml` topology into this
        unstarted cluster using the server's authoritative Compose parser.

        Returns a ``{service_name: NodeHandle}`` mapping for all loaded nodes.
        """
        if self._started:
            raise ClusterError("cannot load_compose() after cluster has started")
        host_path = self._host_path(path)
        conv = await self.from_compose(path)
        handles = self._apply_spec(
            conv.get("spec"),
            base_dir=os.path.dirname(host_path),
        )
        if name is not None and name.strip():
            self.name = name
        return handles

    def configure_node(
        self,
        name: str,
        *,
        command: Optional[Union[str, Sequence[str]]] = None,
        env: Optional[Union[Sequence[str], Dict[str, str]]] = None,
        display: Optional[bool] = None,
        display_width: Optional[int] = None,
        display_height: Optional[int] = None,
        disk_mib: Optional[int] = None,
        mem_mib: Optional[int] = None,
        ebpf: Optional[EbpfInput] = None,
    ) -> NodeHandle:
        """Applies pre-start overrides to an already-registered or Compose-loaded node."""
        if self._started:
            raise ClusterError("cannot configure_node() after cluster has started")
        target = next((n for n in self._nodes if n.get("name") == name), None)
        if target is None:
            raise ClusterError(f"unknown node {name!r}")

        staged = dict(target)
        if command is not None:
            staged["command"] = (
                shlex.split(command) if isinstance(command, str) else list(command)
            )
        if env is not None:
            merged: List[str] = list(staged.get("env") or [])
            updates = (
                [f"{k}={v}" for k, v in env.items()]
                if isinstance(env, dict)
                else list(env)
            )
            for entry in updates:
                key = entry.split("=", 1)[0]
                merged = [e for e in merged if e.split("=", 1)[0] != key]
                merged.append(entry)
            staged["env"] = merged
        if display is not None:
            staged["display"] = bool(display)
            if not display:
                staged.pop("display_width", None)
                staged.pop("display_height", None)
        if display_width is not None:
            staged["display_width"] = int(display_width)
        if display_height is not None:
            staged["display_height"] = int(display_height)
        if disk_mib is not None:
            staged["disk_mib"] = int(disk_mib)
        if mem_mib is not None:
            staged["mem_mib"] = int(mem_mib)
        if ebpf is not None:
            existing = list(staged.get("ebpf") or [])
            staged["ebpf"] = existing + normalize_ebpf_specs(ebpf)

        target.clear()
        target.update(staged)
        return NodeHandle(self, name)

    def set_network(
        self,
        *,
        subnet: Optional[str] = None,
        latency_ms: Optional[int] = None,
        latency_us: Optional[int] = None,
        jitter_ms: Optional[int] = None,
        jitter_us: Optional[int] = None,
        drop_ppm: Optional[int] = None,
        duplicate_ppm: Optional[int] = None,
    ) -> None:
        """Applies pre-start overrides to cluster-wide virtual network settings."""
        if self._started:
            raise ClusterError("cannot set_network() after cluster has started")
        staged = dict(self._network)
        if subnet is not None:
            staged["subnet"] = subnet
        if latency_us is not None:
            staged.pop("latency_ms", None)
            staged["latency_us"] = int(latency_us)
        elif latency_ms is not None:
            staged.pop("latency_us", None)
            staged["latency_ms"] = int(latency_ms)
        if jitter_us is not None:
            staged.pop("jitter_ms", None)
            staged["jitter_us"] = int(jitter_us)
        elif jitter_ms is not None:
            staged.pop("jitter_us", None)
            staged["jitter_ms"] = int(jitter_ms)
        if drop_ppm is not None:
            staged["drop_ppm"] = int(drop_ppm)
        if duplicate_ppm is not None:
            staged["duplicate_ppm"] = int(duplicate_ppm)
        self._network = staged

    async def ls(self) -> List[Dict[str, Any]]:
        resp = await self._grpc.invoke(
            lambda s: s.ListClusters(cluster_pb2.Empty())
        )
        return list(json.loads(resp.json).get("clusters", []))

    async def show(self, cluster: Optional[str] = None) -> Dict[str, Any]:
        req = cluster_pb2.OptionalClusterRequest()
        resolved_cluster = self._resolve_cluster(cluster)
        if resolved_cluster is not None:
            req.cluster = resolved_cluster
        resp = await self._grpc.invoke(lambda s: s.ShowCluster(req))
        return json.loads(resp.json)

    async def remove(self, *clusters: str) -> List[str]:
        resolved = [
            _resolve_local_cluster_selector(c, self._grpc.is_local_target)
            for c in clusters
        ]
        resp = await self._grpc.invoke(
            lambda s: s.RemoveClusters(
                cluster_pb2.RemoveClustersRequest(clusters=resolved)
            )
        )
        return list(resp.removed)

    async def prune(
        self,
        *,
        older_than: Optional[Union[str, int, float, timedelta]] = None,
        keep: Optional[int] = None,
        name: Optional[str] = None,
        verdict: Optional[str] = None,
        invalid: bool = False,
        dry_run: bool = False,
    ) -> Dict[str, Any]:
        """Prune recorded cluster runs by age, count, name, verdict, or validation status."""
        req = cluster_pb2.PruneClustersRequest(
            invalid=bool(invalid),
            dry_run=bool(dry_run),
        )
        if older_than is not None:
            req.older_than_secs = _parse_duration_secs(older_than)
        if keep is not None:
            if keep < 0:
                raise ValueError("keep must be non-negative")
            req.keep = int(keep)
        if name is not None:
            req.name = str(name)
        if verdict is not None:
            req.verdict = str(verdict)
        resp = await self._grpc.invoke(lambda s: s.PruneClusters(req))
        return json.loads(resp.json)

    async def replay(
        self,
        cluster: Optional[str] = None,
        *,
        machine: str = "every",
    ) -> Dict[str, Any]:
        req = cluster_pb2.ReplayRequest(machine=machine)
        resolved_cluster = self._resolve_cluster(cluster)
        if resolved_cluster is not None:
            req.cluster = resolved_cluster
        resp = await self._grpc.invoke(lambda s: s.Replay(req))
        return json.loads(resp.json)

    async def fork(
        self,
        at_ms: int,
        *,
        schedule: int = 1,
        seed: Optional[int] = None,
        keyframes: bool = True,
        echo: bool = False,
        cluster: Optional[str] = None,
    ) -> Dict[str, Any]:
        req = cluster_pb2.ForkRequest(
            at_ms=int(at_ms),
            schedule=int(schedule),
            keyframes=bool(keyframes),
            echo=bool(echo),
        )
        if seed is not None:
            req.seed = int(seed)
        resolved_cluster = self._resolve_cluster(cluster)
        if resolved_cluster is not None:
            req.cluster = resolved_cluster
        resp = await self._grpc.invoke(lambda s: s.Fork(req))
        return json.loads(resp.json)

    async def snapshot(self, name: Optional[str] = None) -> str:
        req = cluster_pb2.SnapshotRequest()
        if name is not None:
            req.name = name
        resp = await self._grpc.invoke(lambda s: s.Snapshot(req))
        return str(resp.snapshot)

    async def save_snapshot(
        self, path: Union[str, os.PathLike[str]], name: Optional[str] = None
    ) -> str:
        req = cluster_pb2.SaveSnapshotRequest(path=self._host_path(path))
        if name is not None:
            req.name = name
        resp = await self._grpc.invoke(lambda s: s.SaveSnapshot(req))
        return str(resp.path)

    @classmethod
    async def from_snapshot(
        cls,
        path: Union[str, os.PathLike[str]],
        *,
        name: Optional[str] = None,
        keyframes: Optional[bool] = None,
        echo: bool = False,
        clock: Optional[str] = None,
        cpu: Optional[str] = None,
        falsim_bin: Optional[str] = None,
        target: Optional[str] = None,
        socket_path: Optional[str] = None,
        dedicated: bool = False,
    ) -> "Cluster":
        c = cls(
            name=name or "snapshot-branch",
            keyframes=keyframes,
            echo=echo,
            clock=clock,
            cpu=cpu,
            falsim_bin=falsim_bin,
            target=target,
            socket_path=socket_path,
            dedicated=dedicated,
        )
        req = cluster_pb2.StartFromSnapshotRequest(
            path=c._host_path(path), echo=bool(echo)
        )
        if name is not None:
            req.name = name
        if keyframes is not None:
            req.keyframes = bool(keyframes)
        try:
            await c._grpc.invoke(lambda s: s.StartFromSnapshot(req))
        except BaseException:
            await c._grpc.close()
            raise
        c._started = True
        c._finished = False
        c.result = None
        return c

    @classmethod
    async def fan_out(
        cls,
        snapshot_path: Union[str, os.PathLike[str]],
        items: Sequence[T],
        worker_fn: Callable[["Cluster", T], Awaitable[R]],
        *,
        max_workers: Optional[int] = None,
        name_prefix: str = "branch",
        keyframes: Optional[bool] = None,
        echo: bool = False,
        clock: Optional[str] = None,
        cpu: Optional[str] = None,
        falsim_bin: Optional[str] = None,
        target: Optional[str] = None,
    ) -> List[Tuple[T, R]]:
        workers = max_workers or min(len(items), os.cpu_count() or 1) or 1
        effective_target = target or os.environ.get("FALSIM_GRPC_TARGET")
        if effective_target:
            if workers > 1 and len(items) > 1:
                raise ValueError(
                    "Cluster.fan_out with max_workers > 1 cannot share a single "
                    "remote gRPC server (FALSIM_GRPC_TARGET); set max_workers=1 "
                    "or unset FALSIM_GRPC_TARGET to spawn parallel local servers"
                )
            use_dedicated = False
        else:
            use_dedicated = True
        sem = asyncio.Semaphore(workers)

        async def _run_one(item: T) -> Tuple[T, R]:
            async with sem:
                c = await cls.from_snapshot(
                    snapshot_path,
                    name=f"{name_prefix}-{item}",
                    keyframes=keyframes,
                    echo=echo,
                    clock=clock,
                    cpu=cpu,
                    falsim_bin=falsim_bin,
                    target=effective_target,
                    dedicated=use_dedicated,
                )
                async with c:
                    return item, await worker_fn(c, item)

        return list(await asyncio.gather(*(_run_one(item) for item in items)))

    async def restore(self, snapshot: str) -> Dict[str, Any]:
        resp = await self._grpc.invoke(
            lambda s: s.Restore(cluster_pb2.RestoreRequest(snapshot=snapshot))
        )
        return {
            "snapshot": resp.snapshot,
            "cluster_ns": int(resp.cluster_ns),
            "cluster_step": int(resp.cluster_step),
        }

    async def checkpoint(self, name: Optional[str] = None) -> Dict[str, Any]:
        """Captures a fast, zero-disk in-RAM checkpoint for sub-millisecond :meth:`rewind`."""
        req = cluster_pb2.CheckpointRequest()
        if name is not None:
            req.name = name
        resp = await self._grpc.invoke(lambda s: s.Checkpoint(req))
        return {
            "checkpoint": str(resp.checkpoint),
            "cluster_ns": int(resp.cluster_ns),
            "cluster_step": int(resp.cluster_step),
        }

    async def rewind(
        self,
        checkpoint: str,
        *,
        branch: Optional[Union[BranchConfig, Dict[str, Any]]] = None,
    ) -> Dict[str, Any]:
        """Rewinds the live cluster in place to an in-RAM checkpoint created by
        :meth:`checkpoint`, optionally applying fresh :class:`BranchConfig` perturbations."""
        req = cluster_pb2.RewindRequest(checkpoint=checkpoint)
        if branch is not None:
            payload = branch.to_dict() if isinstance(branch, BranchConfig) else dict(branch)
            req.branch_json = json.dumps(payload)
        resp = await self._grpc.invoke(lambda s: s.Rewind(req))
        return {
            "checkpoint": str(resp.checkpoint),
            "cluster_ns": int(resp.cluster_ns),
            "cluster_step": int(resp.cluster_step),
            "pages_rewritten": int(resp.pages_rewritten),
        }

    async def explore(
        self,
        spec_path: Optional[Union[str, os.PathLike[str]]] = None,
        *,
        mode: str = "guided",
        branches: Optional[int] = None,
        time_budget_ms: Optional[int] = None,
        sample_ms: int = 20,
        edge_buckets: str = "presence",
        sancov: str = "all",
        sancov_nodes: Optional[Sequence[str]] = None,
        warm_ms: int = 50,
        warm_until_signal: Optional[str] = None,
        quiesce_ms: int = 0,
        warm_cache: bool = True,
        seed: Optional[int] = None,
        jobs: Optional[int] = None,
        epoch: Optional[int] = None,
        mem_mib: Optional[int] = None,
        cores: Optional[int] = None,
        max_virtual_ms: Optional[int] = None,
        nemesis: bool = False,
        buggify: bool = False,
        jitter_ms: Optional[int] = None,
        jitter_us: Optional[int] = None,
        disk_faults: Optional[Union[DiskFaults, Dict[str, Any]]] = None,
        all: bool = False,
        max_failure_groups: Optional[int] = None,
        abort_on_systematic_failure: bool = True,
        strict_properties: bool = False,
        edge_pause_ppm: int = 0,
        edge_pause_mode: str = "uniform",
        sched_fuzz_ppm: Optional[int] = None,
        record_failure: bool = False,
        record_max_groups: Optional[int] = None,
        minimize: bool = False,
        minimize_max_trials: Optional[int] = None,
        minimize_budget_ms: Optional[int] = None,
        minimize_out: Optional[Union[str, os.PathLike[str]]] = None,
        repro_out: Optional[Union[str, os.PathLike[str]]] = None,
        report_html: Optional[Union[str, os.PathLike[str]]] = None,
        report_out: Optional[Union[str, os.PathLike[str]]] = None,
        coverage_out: Optional[Union[str, os.PathLike[str]]] = None,
        corpus_in: Optional[Union[str, os.PathLike[str]]] = None,
        corpus_out: Optional[Union[str, os.PathLike[str]]] = None,
        wall_timeout_ms: Optional[int] = None,
        sites_from: Optional[Sequence[Union[str, os.PathLike[str]]]] = None,
        known_probes: Optional[Sequence[str]] = None,
        trigger_probes: Optional[Sequence[str]] = None,
        shard_index: Optional[int] = None,
        shard_count: Optional[int] = None,
        backend: Optional[str] = None,
        shards: int = 1,
        hotbed_url: Optional[str] = None,
        hotbed_override: Optional[Dict[str, Optional[Union[str, Dict[str, Any]]]]] = None,
        arch: Optional[str] = None,
        node: Optional[str] = None,
        mem_bytes: Optional[int] = None,
        cpus: Optional[int] = None,
        timeout_seconds: Optional[int] = None,
        want_report_html: Optional[bool] = None,
        want_repro: Optional[bool] = None,
        on_started: Optional[Callable[[Dict[str, Any]], Any]] = None,
        on_progress: Optional[Callable[[Dict[str, Any]], Any]] = None,
        forward_progress: Union[bool, Dict[str, Any]] = False,
    ) -> Dict[str, Any]:
        """Explores the cluster from a warm root over worker processes, as
        ``falsim cluster explore`` does.

        ``mode="guided"`` keeps the runs that reach coverage no run reached
        (probes, BUGGIFY sites and sanitizer edges, read from each node's
        coverage region) and forks them at virtual times along their runs;
        ``mode="flat"`` is a seed sweep of the root. ``branches`` caps the
        runs and ``time_budget_ms`` the wall time; ``sample_ms`` is how often
        a guided run's coverage is read. ``sites_from`` names guest binaries
        (host paths) built with the C or Rust SDK, whose probes no run reached
        the report lists as ``unreached_probes``.

        Either pass ``spec_path`` pointing to a JSON cluster spec file, or call on a
        configured ``Cluster`` instance with nodes registered via :meth:`add_node`.
        """
        if mode not in ("guided", "flat"):
            raise ClusterError(f"unknown explore mode {mode!r} (expected 'guided' or 'flat')")
        if edge_buckets not in ("presence", "afl"):
            raise ClusterError(
                f"unknown edge_buckets mode {edge_buckets!r} (expected 'presence' or 'afl')"
            )
        if edge_pause_mode not in ("uniform", "adaptive"):
            raise ClusterError(
                f"unknown edge_pause_mode {edge_pause_mode!r} (expected 'uniform' or 'adaptive')"
            )
        eff_sched_fuzz_ppm = (
            int(sched_fuzz_ppm)
            if sched_fuzz_ppm is not None
            else (getattr(self, "_sched_fuzz_ppm", 0) if spec_path is None else 0)
        )
        if not (0 <= eff_sched_fuzz_ppm <= 1_000_000):
            raise ClusterError(
                f"sched_fuzz_ppm ({eff_sched_fuzz_ppm}) must be in 0..=1_000_000"
            )
        if sancov not in ("all", "services", "service", "none"):
            raise ClusterError(
                f"unknown sancov filter {sancov!r} (expected 'all', 'services', or 'none')"
            )
        if sancov_nodes is not None:
            if isinstance(sancov_nodes, str):
                raise ClusterError(
                    "sancov_nodes must be a sequence of node names, not a single string"
                )
            nodes_list = [str(n) for n in sancov_nodes]
            if sancov != "all":
                raise ClusterError(
                    f"cannot combine sancov={sancov!r} with explicit sancov_nodes"
                )
            if not nodes_list:
                raise ClusterError(
                    "sancov_nodes must not be empty (use sancov='none' to disable SanCov edges)"
                )
        else:
            nodes_list = None

        effective_backend = resolve_backend(
            backend if backend is not None else getattr(self, "_backend", None)
        )
        if effective_backend == "hotbed":
            if corpus_in is not None or corpus_out is not None:
                raise ClusterError(
                    "corpus_in and corpus_out are not yet supported with backend='hotbed'; "
                    "use backend='local'"
                )
            req_payload = self.to_explore_request(
                spec_path,
                mode=mode,
                branches=branches,
                time_budget_ms=time_budget_ms,
                sample_ms=sample_ms,
                edge_buckets=edge_buckets,
                sancov=sancov,
                sancov_nodes=nodes_list,
                warm_ms=warm_ms,
                warm_until_signal=warm_until_signal,
                quiesce_ms=quiesce_ms,
                warm_cache=warm_cache,
                seed=seed,
                jobs=jobs,
                epoch=epoch,
                mem_mib=mem_mib,
                cores=cores,
                max_virtual_ms=max_virtual_ms,
                nemesis=nemesis,
                buggify=buggify,
                jitter_ms=jitter_ms,
                jitter_us=jitter_us,
                disk_faults=disk_faults,
                all=all,
                max_failure_groups=max_failure_groups,
                abort_on_systematic_failure=abort_on_systematic_failure,
                strict_properties=strict_properties,
                edge_pause_ppm=edge_pause_ppm,
                edge_pause_mode=edge_pause_mode,
                sched_fuzz_ppm=eff_sched_fuzz_ppm,
                record_failure=record_failure,
                record_max_groups=record_max_groups,
                minimize=minimize,
                minimize_max_trials=minimize_max_trials,
                minimize_budget_ms=minimize_budget_ms,
                want_report_html=(
                    want_report_html if want_report_html is not None else (report_html is not None)
                ),
                want_repro=(
                    want_repro
                    if want_repro is not None
                    else (repro_out is not None or minimize_out is not None)
                ),
                wall_timeout_ms=wall_timeout_ms,
                sites_from=sites_from,
                known_probes=known_probes,
                trigger_probes=trigger_probes,
                shards=shards,
                arch=arch,
                node=node,
                mem_bytes=mem_bytes,
                cpus=cpus,
                timeout_seconds=timeout_seconds,
                override=hotbed_override,
            )
            hb = HotbedBackend(
                hotbed_url if hotbed_url is not None else getattr(self, "_hotbed_url", None)
            )
            spec_dict = req_payload.get("spec")
            if isinstance(spec_dict, dict) and (
                spec_dict.get("corpus_in") is not None
                or spec_dict.get("corpus_out") is not None
            ):
                raise ClusterError(
                    "spec corpus_in and corpus_out are not yet supported with backend='hotbed'; "
                    "use backend='local'"
                )
            if isinstance(spec_dict, dict):
                for node_entry in spec_dict.get("nodes", []):
                    if isinstance(node_entry, dict) and node_entry.get("mounts"):
                        raise ClusterError(
                            "local host `mounts` are not supported with backend='hotbed'; "
                            "use backend='local'"
                        )
            return await hb.explore(
                req_payload["spec"],
                req_payload["options"],
                known_probes=req_payload["known_probes"],
                shards=req_payload["shards"],
                arch=req_payload.get("arch"),
                node=req_payload.get("node"),
                mem_bytes=req_payload.get("mem_bytes"),
                cpus=req_payload.get("cpus"),
                timeout_seconds=req_payload.get("timeout_seconds"),
                want_report_html=req_payload.get("want_report_html"),
                want_repro=req_payload.get("want_repro"),
                override=req_payload.get("override"),
                report_out=report_out,
                report_html=report_html,
                repro_out=repro_out if repro_out is not None else minimize_out,
                on_started=on_started,
                on_progress=on_progress,
                forward_progress=forward_progress,
            )

        params: Dict[str, Any] = {
            "mode": mode,
            "sample_ms": int(sample_ms),
            "edge_buckets": edge_buckets,
            "sancov": sancov,
            "warm_ms": int(warm_ms),
            "quiesce_ms": int(quiesce_ms),
            "warm_cache": bool(warm_cache),
            "seed": int(seed if seed is not None else (self._seed or 0)),
            "nemesis_enabled": bool(nemesis),
            "buggify": bool(buggify),
            "all": bool(all),
            "abort_on_systematic_failure": bool(abort_on_systematic_failure),
            "strict_properties": bool(strict_properties),
            "edge_pause_ppm": int(edge_pause_ppm),
            "edge_pause_mode": edge_pause_mode,
            "sched_fuzz_ppm": eff_sched_fuzz_ppm,
            "record_failure": bool(record_failure),
            "minimize": bool(minimize),
        }
        if branches is not None:
            params["branches"] = int(branches)
        if warm_until_signal is not None:
            params["warm_until_signal"] = str(warm_until_signal)
        if max_failure_groups is not None:
            params["max_failure_groups"] = int(max_failure_groups)
        if spec_path is not None:
            params["spec_path"] = self._host_path(spec_path)
        else:
            if not self._nodes:
                raise ClusterError(
                    "explore() requires either spec_path or nodes registered via add_node()"
                )
            params["name"] = self.name
            params["mem_mib"] = mem_mib if mem_mib is not None else self._mem_mib
            params["cores"] = cores if cores is not None else self._cores
            params["stop_when"] = self._stop_when
            params["max_virtual_ms"] = (
                max_virtual_ms if max_virtual_ms is not None else self._max_virtual_ms
            )
            if self._slice_us is not None:
                params["slice_us"] = self._slice_us
            params["network"] = self._network
            params["links"] = self._links
            params["packages"] = self._packages
            params["nodes"] = self._nodes
            if self._faults:
                params["faults"] = self._faults
            if self._nemesis is not None:
                params["nemesis"] = self._nemesis
            spec_triggers = getattr(self, "_trigger_probes", None)
            if spec_triggers:
                params["spec_trigger_probes"] = list(spec_triggers)
            spec_ebpf = getattr(self, "_ebpf", None)
            if spec_ebpf:
                params["ebpf"] = [dict(e) for e in spec_ebpf]
            spec_corpus_in = getattr(self, "_corpus_in", None)
            if spec_corpus_in is not None:
                params["spec_corpus_in"] = self._host_path(spec_corpus_in)
            spec_corpus_out = getattr(self, "_corpus_out", None)
            if spec_corpus_out is not None:
                params["spec_corpus_out"] = self._host_path(spec_corpus_out)
        if time_budget_ms is not None:
            params["time_budget_ms"] = int(time_budget_ms)
        if jobs is not None:
            params["jobs"] = int(jobs)
        if epoch is not None:
            params["epoch"] = int(epoch)
        elif self._epoch is not None:
            params["epoch"] = int(self._epoch)
        if spec_path is not None:
            if mem_mib is not None:
                params["mem_mib"] = int(mem_mib)
            if cores is not None:
                params["cores"] = int(cores)
            if max_virtual_ms is not None:
                params["max_virtual_ms"] = int(max_virtual_ms)
        if jitter_ms is not None:
            params["jitter_ms"] = int(jitter_ms)
        if jitter_us is not None:
            params["jitter_us"] = int(jitter_us)
        if disk_faults is not None:
            params["disk_faults"] = (
                disk_faults.to_dict()
                if isinstance(disk_faults, DiskFaults)
                else dict(disk_faults)
            )
        if record_max_groups is not None:
            params["record_max_groups"] = int(record_max_groups)
        if minimize_max_trials is not None:
            params["minimize_max_trials"] = int(minimize_max_trials)
        if minimize_budget_ms is not None:
            params["minimize_budget_ms"] = int(minimize_budget_ms)
        if minimize_out is not None:
            params["minimize_out"] = self._host_path(minimize_out)
        if repro_out is not None:
            params["repro_out"] = self._host_path(repro_out)
        if report_html is not None:
            params["report_html"] = self._host_path(report_html)
        if report_out is not None:
            params["report_out"] = self._host_path(report_out)
        if coverage_out is not None:
            params["coverage_out"] = self._host_path(coverage_out)
        if corpus_in is not None:
            params["corpus_in"] = self._host_path(corpus_in)
        if corpus_out is not None:
            params["corpus_out"] = self._host_path(corpus_out)
        if wall_timeout_ms is not None:
            params["wall_timeout_ms"] = int(wall_timeout_ms)
        if sites_from:
            params["sites_from"] = [self._host_path(p) for p in sites_from]
        if known_probes:
            params["known_probes"] = [str(p) for p in known_probes]
        if trigger_probes:
            params["trigger_probes"] = [str(p) for p in trigger_probes]
        if shard_index is not None or shard_count is not None:
            if shard_index is None or shard_count is None:
                raise ClusterError("shard_index and shard_count must be set together")
            params["shard_index"] = int(shard_index)
            params["shard_count"] = int(shard_count)
        if nodes_list is not None:
            params["sancov_nodes"] = nodes_list
        resp = await self._grpc.invoke(
            lambda s: s.Explore(
                cluster_pb2.ExploreRequest(params_json=json.dumps(params))
            )
        )
        return json.loads(resp.json)

    async def merge_reports(
        self,
        report_paths: Sequence[Union[str, os.PathLike[str]]],
        *,
        coverage_paths: Sequence[Union[str, os.PathLike[str]]] = (),
        repro_paths: Sequence[Union[str, os.PathLike[str]]] = (),
        out_path: Optional[Union[str, os.PathLike[str]]] = None,
        report_html: Optional[Union[str, os.PathLike[str]]] = None,
        repro_out: Optional[Union[str, os.PathLike[str]]] = None,
    ) -> Dict[str, Any]:
        """Merges sharded ``ExploreReport`` JSON files (and optional coverage
        digests and reproducers) into a single authoritative report via
        ``ClusterService.MergeReports``."""
        if not report_paths:
            raise ValueError("merge_reports requires at least one report path")
        req = cluster_pb2.MergeReportsRequest(
            report_paths=[self._host_path(p) for p in report_paths],
            coverage_paths=[self._host_path(p) for p in coverage_paths],
            repro_paths=[self._host_path(p) for p in repro_paths],
        )
        if out_path is not None:
            req.out_path = self._host_path(out_path)
        if report_html is not None:
            req.report_html = self._host_path(report_html)
        if repro_out is not None:
            req.repro_out = self._host_path(repro_out)
        resp = await self._grpc.invoke(lambda s: s.MergeReports(req))
        return json.loads(resp.json)

    async def replay_reproducer(
        self,
        path: Union[str, os.PathLike[str]],
        *,
        record: bool = False,
        wall_timeout_ms: Optional[int] = None,
    ) -> Dict[str, Any]:
        """Replays an exported ``MinimizedReproducer`` JSON artifact and
        optionally records full keyframes when the expected failure reproduces."""
        req = cluster_pb2.ReplayReproducerRequest(
            path=self._host_path(path),
            record=bool(record),
        )
        if wall_timeout_ms is not None:
            req.wall_timeout_ms = int(wall_timeout_ms)
        resp = await self._grpc.invoke(lambda s: s.ReplayReproducer(req))
        return json.loads(resp.json)

    async def minimize_reproducer(
        self,
        path: Union[str, os.PathLike[str]],
        *,
        out_path: Optional[Union[str, os.PathLike[str]]] = None,
        jobs: Optional[int] = None,
        max_trials: Optional[int] = None,
        wall_timeout_ms: Optional[int] = None,
        record: bool = False,
    ) -> Dict[str, Any]:
        """Minimizes an exported ``MinimizedReproducer`` JSON artifact post-hoc
        across a warm worker pool."""
        req = cluster_pb2.MinimizeReproducerRequest(
            path=self._host_path(path),
            record=bool(record),
        )
        if out_path is not None:
            req.out_path = self._host_path(out_path)
        if jobs is not None:
            req.jobs = int(jobs)
        if max_trials is not None:
            req.max_trials = int(max_trials)
        if wall_timeout_ms is not None:
            req.wall_timeout_ms = int(wall_timeout_ms)
        resp = await self._grpc.invoke(lambda s: s.MinimizeReproducer(req))
        return json.loads(resp.json)

    async def finish(
        self,
        *,
        verdict: Optional[str] = None,
        reason: Optional[str] = None,
    ) -> Dict[str, Any]:
        if self._finished:
            assert self.result is not None
            return self.result
        req = cluster_pb2.FinishRequest()
        if verdict is not None:
            req.verdict = verdict
        if reason is not None:
            req.reason = reason
        resp = await self._grpc.invoke(lambda s: s.Finish(req))
        res = json.loads(resp.json)
        self._finished = True
        self.result = res
        return res

    async def close(self) -> None:
        self._started = False
        await self._grpc.close()

    async def __aenter__(self) -> "Cluster":
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        try:
            if self._started and not self._finished:
                if exc is not None:
                    try:
                        await self.finish(
                            verdict="failed",
                            reason=f"{exc_type.__name__}: {exc}",
                        )
                    except Exception:
                        pass
                else:
                    await self.finish()
        finally:
            await self.close()
