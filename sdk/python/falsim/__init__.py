"""Async Python SDK for Falsim multi-node deterministic cluster simulation.

Speaks gRPC (``falsim.cluster.v1.ClusterService``) to ``falsim cluster serve``
over a Unix domain socket (default) or TCP using pure-Python ``grpclib``.

Guest code inside cluster VMs can import ``from falsim.guest import meta,
signal, barrier`` using only the Python standard library; host-side exports
requiring ``grpclib``/``protobuf`` are loaded lazily via PEP 562 ``__getattr__``.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from . import ebpf, guest

if TYPE_CHECKING:
    from .cluster import Cluster, ClusterInspection, LocalTcpProxy
    from .grpc_client import (
        TunnelReader,
        TunnelWriter,
        default_app_socket,
        discover_app_socket,
        find_falsim_bin,
    )
    from .hotbed import (
        HotbedBackend,
        emit_hotbed_progress,
        estimate_hotbed_mem_bytes,
        extract_probe_sites_from_elf,
        parse_hotbed_override,
    )
    from .hid import (
        ABS_X,
        ABS_Y,
        BTN_LEFT,
        BTN_MIDDLE,
        BTN_RIGHT,
        EV_ABS,
        EV_KEY,
        EV_REL,
        EV_SYN,
        KEY_LEFTSHIFT,
        REL_HWHEEL,
        REL_WHEEL,
        SYN_REPORT,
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

_LAZY_EXPORTS: dict[str, tuple[str, str]] = {
    "Cluster": (".cluster", "Cluster"),
    "ClusterInspection": (".cluster", "ClusterInspection"),
    "LocalTcpProxy": (".cluster", "LocalTcpProxy"),
    "TunnelReader": (".grpc_client", "TunnelReader"),
    "TunnelWriter": (".grpc_client", "TunnelWriter"),
    "default_app_socket": (".grpc_client", "default_app_socket"),
    "discover_app_socket": (".grpc_client", "discover_app_socket"),
    "find_falsim_bin": (".grpc_client", "find_falsim_bin"),
    "HotbedBackend": (".hotbed", "HotbedBackend"),
    "emit_hotbed_progress": (".hotbed", "emit_hotbed_progress"),
    "estimate_hotbed_mem_bytes": (".hotbed", "estimate_hotbed_mem_bytes"),
    "extract_probe_sites_from_elf": (".hotbed", "extract_probe_sites_from_elf"),
    "parse_hotbed_override": (".hotbed", "parse_hotbed_override"),
    "NodeHandle": (".node", "NodeHandle"),
    "BranchConfig": (".types", "BranchConfig"),
    "ClusterError": (".types", "ClusterError"),
    "DeadlockError": (".types", "DeadlockError"),
    "DiskFaults": (".types", "DiskFaults"),
    "Nemesis": (".types", "Nemesis"),
    "ProbeEvent": (".types", "ProbeEvent"),
    "SignalEvent": (".types", "SignalEvent"),
    "ABS_X": (".hid", "ABS_X"),
    "ABS_Y": (".hid", "ABS_Y"),
    "BTN_LEFT": (".hid", "BTN_LEFT"),
    "BTN_MIDDLE": (".hid", "BTN_MIDDLE"),
    "BTN_RIGHT": (".hid", "BTN_RIGHT"),
    "EV_ABS": (".hid", "EV_ABS"),
    "EV_KEY": (".hid", "EV_KEY"),
    "EV_REL": (".hid", "EV_REL"),
    "EV_SYN": (".hid", "EV_SYN"),
    "KEY_LEFTSHIFT": (".hid", "KEY_LEFTSHIFT"),
    "REL_HWHEEL": (".hid", "REL_HWHEEL"),
    "REL_WHEEL": (".hid", "REL_WHEEL"),
    "SYN_REPORT": (".hid", "SYN_REPORT"),
}


def __getattr__(name: str) -> Any:
    target = _LAZY_EXPORTS.get(name)
    if target is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    mod_name, attr_name = target
    from importlib import import_module

    mod = import_module(mod_name, __name__)
    val = getattr(mod, attr_name)
    globals()[name] = val
    return val


__all__ = [
    "BranchConfig",
    "Cluster",
    "ebpf",
    "ClusterError",
    "ClusterInspection",
    "DeadlockError",
    "DiskFaults",
    "LocalTcpProxy",
    "Nemesis",
    "NodeHandle",
    "ProbeEvent",
    "SignalEvent",
    "TunnelReader",
    "TunnelWriter",
    "default_app_socket",
    "discover_app_socket",
    "find_falsim_bin",
    "HotbedBackend",
    "emit_hotbed_progress",
    "estimate_hotbed_mem_bytes",
    "extract_probe_sites_from_elf",
    "parse_hotbed_override",
    "guest",
    "EV_SYN",
    "EV_KEY",
    "EV_REL",
    "EV_ABS",
    "SYN_REPORT",
    "ABS_X",
    "ABS_Y",
    "REL_HWHEEL",
    "REL_WHEEL",
    "BTN_LEFT",
    "BTN_RIGHT",
    "BTN_MIDDLE",
    "KEY_LEFTSHIFT",
]
