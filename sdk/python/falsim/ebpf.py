"""Declarative, Rust Aya source, and precompiled eBPF builders for the Python SDK.

Produces wire-compatible ``EbpfSpec`` dicts (``program``, ``rust_source``, and
raw base64 ``object``) compiled on the host (or Hotbed L0 server) and attached
automatically by ``falsim-init`` before the guest workload starts.
"""

from __future__ import annotations

import base64
import os
from typing import Any, Dict, List, Optional, Sequence, Union

EbpfExprInput = Union[Dict[str, Any], int]
EbpfSpecItem = Dict[str, Any]
EbpfInput = Union[EbpfSpecItem, Sequence[EbpfSpecItem]]


def _host_path(raw: Union[str, os.PathLike[str]]) -> str:
    return os.fspath(raw)


def _to_expr(val: EbpfExprInput) -> Dict[str, Any]:
    if isinstance(val, bool) or isinstance(val, int):
        return {"kind": "int", "value": int(val)}
    if isinstance(val, dict):
        return dict(val)
    raise TypeError(f"expected eBPF expression dict or int, got {type(val).__name__}")


def _counter_name(name: str) -> str:
    cleaned = name[1:] if name.startswith("@") else name
    if not cleaned:
        raise ValueError("eBPF counter name must not be empty")
    return cleaned


def _collect_track_procs(
    track_proc: Optional[Union[str, Sequence[str]]] = None,
    track_procs: Optional[Sequence[str]] = None,
) -> List[str]:
    procs: List[str] = []
    if isinstance(track_proc, str):
        procs.append(track_proc)
    elif track_proc is not None:
        procs.extend(str(p) for p in track_proc)
    if track_procs is not None:
        for p in track_procs:
            s = str(p)
            if s not in procs:
                procs.append(s)
    return procs


def program(
    hooks: Sequence[Dict[str, Any]],
    *,
    name: Optional[str] = None,
    track_proc: Optional[Union[str, Sequence[str]]] = None,
    track_procs: Optional[Sequence[str]] = None,
) -> Dict[str, Any]:
    """Declares a structured eBPF program IR compiled purely on the host."""
    procs = _collect_track_procs(track_proc=track_proc, track_procs=track_procs)
    out: Dict[str, Any] = {"kind": "program", "hooks": [dict(h) for h in hooks]}
    if name is not None:
        out["name"] = str(name)
    if procs:
        out["track_procs"] = procs
    return out


def ebpf_object(
    raw: Union[bytes, bytearray, memoryview, str],
    *,
    name: Optional[str] = None,
    track_proc: Optional[Union[str, Sequence[str]]] = None,
    track_procs: Optional[Sequence[str]] = None,
) -> Dict[str, Any]:
    """Wraps precompiled ``.bpf.o`` ELF64 bytes (or base64 string) as an escape hatch."""
    if isinstance(raw, str):
        encoded = raw
    else:
        encoded = base64.b64encode(bytes(raw)).decode("ascii")
    out: Dict[str, Any] = {"kind": "object", "bytes": encoded}
    if name is not None:
        out["name"] = str(name)
    procs = _collect_track_procs(track_proc=track_proc, track_procs=track_procs)
    if procs:
        out["track_procs"] = procs
    return out


def object_file(
    path: Union[str, os.PathLike[str]],
    *,
    name: Optional[str] = None,
    track_proc: Optional[Union[str, Sequence[str]]] = None,
    track_procs: Optional[Sequence[str]] = None,
) -> Dict[str, Any]:
    """Reads a precompiled ``.bpf.o`` ELF64 object file from disk."""
    resolved = _host_path(path)
    with open(resolved, "rb") as fh:
        data = fh.read()
    return ebpf_object(
        data,
        name=name or os.path.basename(resolved),
        track_proc=track_proc,
        track_procs=track_procs,
    )


def rust_source(
    source: str,
    *,
    name: Optional[str] = None,
    track_proc: Optional[Union[str, Sequence[str]]] = None,
    track_procs: Optional[Sequence[str]] = None,
) -> Dict[str, Any]:
    """Declares a self-contained Aya Rust eBPF module compiled on the host or Hotbed L0."""
    out: Dict[str, Any] = {"kind": "rust_source", "source": str(source)}
    if name is not None:
        out["name"] = str(name)
    procs = _collect_track_procs(track_proc=track_proc, track_procs=track_procs)
    if procs:
        out["track_procs"] = procs
    return out


def rust_file(
    path: Union[str, os.PathLike[str]],
    *,
    name: Optional[str] = None,
    track_proc: Optional[Union[str, Sequence[str]]] = None,
    track_procs: Optional[Sequence[str]] = None,
) -> Dict[str, Any]:
    """Reads a self-contained Aya Rust eBPF source file from disk."""
    resolved = _host_path(path)
    with open(resolved, "r", encoding="utf-8") as fh:
        source = fh.read()
    return rust_source(
        source,
        name=name or os.path.basename(resolved),
        track_proc=track_proc,
        track_procs=track_procs,
    )


def fentry(
    func: str,
    ops: Sequence[Dict[str, Any]],
    *,
    when: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    hook: Dict[str, Any] = {
        "attach": {"kind": "fentry", "func": str(func)},
        "ops": [dict(s) for s in ops],
    }
    if when is not None:
        hook["filter"] = dict(when)
    return hook


def fexit(
    func: str,
    ops: Sequence[Dict[str, Any]],
    *,
    when: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    hook: Dict[str, Any] = {
        "attach": {"kind": "fexit", "func": str(func)},
        "ops": [dict(s) for s in ops],
    }
    if when is not None:
        hook["filter"] = dict(when)
    return hook


def raw_tp(
    name: str,
    ops: Sequence[Dict[str, Any]],
    *,
    when: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    hook: Dict[str, Any] = {
        "attach": {"kind": "raw_tp", "name": str(name)},
        "ops": [dict(s) for s in ops],
    }
    if when is not None:
        hook["filter"] = dict(when)
    return hook


# Expressions
def int_val(value: int) -> Dict[str, Any]:
    return {"kind": "int", "value": int(value)}


def retval() -> Dict[str, Any]:
    return {"kind": "retval"}


def arg(index: int) -> Dict[str, Any]:
    return {"kind": "arg", "index": int(index)}


def counter(name: str) -> Dict[str, Any]:
    return {"kind": "counter", "name": _counter_name(name)}


def pid() -> Dict[str, Any]:
    return {"kind": "pid"}


def tid() -> Dict[str, Any]:
    return {"kind": "tid"}


def _bin(op: str, lhs: EbpfExprInput, rhs: EbpfExprInput) -> Dict[str, Any]:
    return {"kind": "bin", "op": op, "lhs": _to_expr(lhs), "rhs": _to_expr(rhs)}


def add(lhs: EbpfExprInput, rhs: EbpfExprInput) -> Dict[str, Any]:
    return _bin("add", lhs, rhs)


def sub(lhs: EbpfExprInput, rhs: EbpfExprInput) -> Dict[str, Any]:
    return _bin("sub", lhs, rhs)


def mul(lhs: EbpfExprInput, rhs: EbpfExprInput) -> Dict[str, Any]:
    return _bin("mul", lhs, rhs)


def bit_and(lhs: EbpfExprInput, rhs: EbpfExprInput) -> Dict[str, Any]:
    return _bin("bit_and", lhs, rhs)


def bit_or(lhs: EbpfExprInput, rhs: EbpfExprInput) -> Dict[str, Any]:
    return _bin("bit_or", lhs, rhs)


def shl(lhs: EbpfExprInput, rhs: EbpfExprInput) -> Dict[str, Any]:
    return _bin("shl", lhs, rhs)


def shr(lhs: EbpfExprInput, rhs: EbpfExprInput) -> Dict[str, Any]:
    return _bin("shr", lhs, rhs)


# Conditions
def proc_eq(name: str) -> Dict[str, Any]:
    return {"kind": "proc_eq", "name": str(name)}


def proc_ne(name: str) -> Dict[str, Any]:
    return {"kind": "proc_ne", "name": str(name)}


def comm_eq(name: str) -> Dict[str, Any]:
    return {"kind": "comm_eq", "name": str(name)}


def comm_ne(name: str) -> Dict[str, Any]:
    return {"kind": "comm_ne", "name": str(name)}


def _cmp(op: str, lhs: EbpfExprInput, rhs: EbpfExprInput) -> Dict[str, Any]:
    return {"kind": "cmp", "op": op, "lhs": _to_expr(lhs), "rhs": _to_expr(rhs)}


def eq(lhs: EbpfExprInput, rhs: EbpfExprInput) -> Dict[str, Any]:
    return _cmp("eq", lhs, rhs)


def ne(lhs: EbpfExprInput, rhs: EbpfExprInput) -> Dict[str, Any]:
    return _cmp("ne", lhs, rhs)


def lt(lhs: EbpfExprInput, rhs: EbpfExprInput) -> Dict[str, Any]:
    return _cmp("lt", lhs, rhs)


def le(lhs: EbpfExprInput, rhs: EbpfExprInput) -> Dict[str, Any]:
    return _cmp("le", lhs, rhs)


def gt(lhs: EbpfExprInput, rhs: EbpfExprInput) -> Dict[str, Any]:
    return _cmp("gt", lhs, rhs)


def ge(lhs: EbpfExprInput, rhs: EbpfExprInput) -> Dict[str, Any]:
    return _cmp("ge", lhs, rhs)


def all_of(*conds: Dict[str, Any]) -> Dict[str, Any]:
    return {"kind": "and", "conds": [dict(c) for c in conds]}


def any_of(*conds: Dict[str, Any]) -> Dict[str, Any]:
    return {"kind": "or", "conds": [dict(c) for c in conds]}


def neg(cond: Dict[str, Any]) -> Dict[str, Any]:
    return {"kind": "not", "cond": dict(cond)}


# Statements
def probe(name: str) -> Dict[str, Any]:
    return {"kind": "probe", "name": str(name)}


def probe_max(name: str, value: EbpfExprInput) -> Dict[str, Any]:
    return {"kind": "probe_max", "name": str(name), "value": _to_expr(value)}


def state_set(slot: int, value: EbpfExprInput) -> Dict[str, Any]:
    return {"kind": "state_set", "slot": int(slot), "value": _to_expr(value)}


def state_clear(slot: int) -> Dict[str, Any]:
    return {"kind": "state_clear", "slot": int(slot)}


def fail(id: str, msg: str = "", *args: EbpfExprInput) -> Dict[str, Any]:
    out: Dict[str, Any] = {"kind": "fail", "id": str(id), "msg": str(msg)}
    if args:
        out["args"] = [_to_expr(a) for a in args]
    return out


def point() -> Dict[str, Any]:
    return {"kind": "point"}


def inc(name: str, delta: int = 1) -> Dict[str, Any]:
    return {"kind": "inc", "counter": _counter_name(name), "delta": int(delta)}


def dec(name: str, delta: int = 1) -> Dict[str, Any]:
    return {"kind": "dec", "counter": _counter_name(name), "delta": int(delta)}


def dec_saturating(name: str) -> Dict[str, Any]:
    return {"kind": "dec_saturating", "counter": _counter_name(name)}


def set_counter(name: str, value: EbpfExprInput) -> Dict[str, Any]:
    return {"kind": "set", "counter": _counter_name(name), "value": _to_expr(value)}


def when(
    cond: Dict[str, Any],
    then_ops: Sequence[Dict[str, Any]],
    else_ops: Optional[Sequence[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    out: Dict[str, Any] = {
        "kind": "when",
        "cond": dict(cond),
        "then_ops": [dict(s) for s in then_ops],
    }
    if else_ops:
        out["else_ops"] = [dict(s) for s in else_ops]
    return out


def ret() -> Dict[str, Any]:
    return {"kind": "return"}


def normalize_ebpf_specs(raw: Optional[EbpfInput]) -> List[Dict[str, Any]]:
    """Normalizes a single eBPF spec dict or sequence into wire dicts."""
    if raw is None:
        return []
    items: Sequence[Any] = [raw] if isinstance(raw, dict) else list(raw)
    out: List[Dict[str, Any]] = []
    for item in items:
        if isinstance(item, dict) and item.get("kind") in ("program", "object", "rust_source"):
            out.append(dict(item))
        else:
            raise ValueError(f"invalid eBPF spec entry: {item!r}")
    return out
