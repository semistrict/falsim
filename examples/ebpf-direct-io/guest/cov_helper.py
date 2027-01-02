"""Minimal /dev/falsim-cov state_tag and buggify helper for storage.py."""

from __future__ import annotations

import json
import mmap
import os
import struct
import urllib.error
import urllib.request

_CONTROL_LEN = 0x30000
_MAGIC = int.from_bytes(b"FCOV", "little")
_VERSION = 4
_BUGGIFY_ENABLED = 8
_BUGGIFY_ACTIVATE_PPM = 12
_BUGGIFY_FIRE_PPM = 16
_BUGGIFY_SEED = 24
_NAMES_USED = 32
_SITES_FULL = 36
_NAMES_FULL = 40
_STATIC_SYMBOLS = 120
_STATE_SLOTS = 32
_STATE_ACTIVE_OFFSET = 128
_STATE_SLOTS_OFFSET = 160
_SYM_SITES_OFFSET = 0x1000
_SITES_OFFSET = 0x9000
_SITE_SIZE = 32
_SITES = 1024
_NAMES_OFFSET = 0x11000
_NAMES_LEN = 0x7000
_SITE_NAME_OFF = 8
_SITE_NAME_LEN = 12
_SITE_KIND = 14
_SITE_STATE = 15
_SITE_CALLS = 16
_KIND_BUGGIFY = 2
_STATE_UNDRAWN = 0
_STATE_INACTIVE = 1
_STATE_ACTIVE = 2
_NO_NAME = 0xFFFFFFFF
_SYMBOL_DRAW_SALT = 0x53594D424F4C4944
_MASK = (1 << 64) - 1
_U16 = struct.Struct("<H")
_U32 = struct.Struct("<I")
_U64 = struct.Struct("<Q")

_REGION: mmap.mmap | None = None
_TRIED = False
_SITES_CACHE: dict[str, tuple[int, int]] = {}


def _open_region() -> mmap.mmap | None:
    global _REGION, _TRIED
    if _TRIED:
        return _REGION
    _TRIED = True
    for dev in ("/dev/falsim-cov", "/falsim/cov"):
        try:
            fd = os.open(dev, os.O_RDWR)
        except OSError:
            continue
        try:
            m = mmap.mmap(fd, _CONTROL_LEN)
            if _U32.unpack_from(m, 0)[0] == _MAGIC and _U32.unpack_from(m, 4)[0] == _VERSION:
                _REGION = m
                return _REGION
            m.close()
        finally:
            os.close(fd)
    return None


def _name_hash(name: str) -> int:
    h = 0xCBF29CE484222325
    for b in name.encode("utf-8"):
        h = ((h ^ b) * 0x100000001B3) & _MASK
    return h or 1


def _draw(seed: int, h: int, call: int) -> int:
    z = (seed ^ h ^ (call * 0x9E3779B97F4A7C15)) & _MASK
    z = (z + 0x9E3779B97F4A7C15) & _MASK
    z = ((z ^ (z >> 30)) * 0xBF58476D1CE4E5B9) & _MASK
    z = ((z ^ (z >> 27)) * 0x94D049BB133111EB) & _MASK
    return z ^ (z >> 31)


def state_tag(slot: int, value: int) -> None:
    m = _open_region()
    if m is None or not (0 <= slot < _STATE_SLOTS):
        return
    # Write 64-bit payload before setting the active byte (no transient-zero window).
    _U64.pack_into(m, _STATE_SLOTS_OFFSET + slot * 8, value & _MASK)
    m[_STATE_ACTIVE_OFFSET + slot] = 1


def _claim_site(m: mmap.mmap, name: str, kind: int) -> tuple[int, int]:
    entry = _SITES_CACHE.get(name)
    if entry is not None:
        h, off = entry
        if off >= 0:
            m[off + _SITE_KIND] |= kind
        return entry

    h = _name_hash(name)
    start = h % _SITES
    off = -1
    for i in range(_SITES):
        slot_off = _SITES_OFFSET + ((start + i) % _SITES) * _SITE_SIZE
        cur = _U64.unpack_from(m, slot_off)[0]
        if cur == 0:
            _U64.pack_into(m, slot_off, h)
            name_bytes = name.encode("utf-8")[:0xFFFF]
            used = _U32.unpack_from(m, _NAMES_USED)[0]
            _U32.pack_into(m, _NAMES_USED, used + len(name_bytes))
            if used <= _NAMES_LEN and len(name_bytes) <= _NAMES_LEN - used:
                m[_NAMES_OFFSET + used : _NAMES_OFFSET + used + len(name_bytes)] = name_bytes
                name_off = used
            else:
                _U32.pack_into(m, _NAMES_FULL, _U32.unpack_from(m, _NAMES_FULL)[0] + 1)
                name_off = _NO_NAME
            _U16.pack_into(m, slot_off + _SITE_NAME_LEN, len(name_bytes))
            _U32.pack_into(m, slot_off + _SITE_NAME_OFF, name_off)
            cur = h
        if cur == h:
            m[slot_off + _SITE_KIND] |= kind
            off = slot_off
            break
    if off < 0:
        _U32.pack_into(m, _SITES_FULL, _U32.unpack_from(m, _SITES_FULL)[0] + 1)
    entry = (h, off)
    _SITES_CACHE[name] = entry
    return entry


def _symbol_draw_key(sym_id: int) -> int:
    return ((sym_id + 1) ^ _SYMBOL_DRAW_SALT) & _MASK


def _claim_symbol_site(m: mmap.mmap, sym_id: int, name: str | None, kind: int) -> int:
    if not (0 <= sym_id < _SITES):
        return -1
    off = _SYM_SITES_OFFSET + sym_id * _SITE_SIZE
    tag = sym_id + 1
    if _U64.unpack_from(m, off)[0] == 0:
        _U64.pack_into(m, off, tag)
        static_count = _U32.unpack_from(m, _STATIC_SYMBOLS)[0]
        if sym_id < static_count or not name:
            _U16.pack_into(m, off + _SITE_NAME_LEN, 0)
            _U32.pack_into(m, off + _SITE_NAME_OFF, _NO_NAME)
        else:
            name_bytes = name.encode("utf-8")[:0xFFFF]
            used = _U32.unpack_from(m, _NAMES_USED)[0]
            _U32.pack_into(m, _NAMES_USED, used + len(name_bytes))
            if used <= _NAMES_LEN and len(name_bytes) <= _NAMES_LEN - used:
                m[_NAMES_OFFSET + used : _NAMES_OFFSET + used + len(name_bytes)] = name_bytes
                name_off = used
            else:
                _U32.pack_into(m, _NAMES_FULL, _U32.unpack_from(m, _NAMES_FULL)[0] + 1)
                name_off = _NO_NAME
            _U16.pack_into(m, off + _SITE_NAME_LEN, len(name_bytes))
            _U32.pack_into(m, off + _SITE_NAME_OFF, name_off)
    m[off + _SITE_KIND] |= kind
    return off


def buggify_id(sym_id: int, name: str | None = None, p: float | None = None) -> bool:
    m = _open_region()
    if m is None or _U32.unpack_from(m, _BUGGIFY_ENABLED)[0] == 0:
        return False
    off = _claim_symbol_site(m, sym_id, name, _KIND_BUGGIFY)
    if off < 0:
        return False
    seed = _U64.unpack_from(m, _BUGGIFY_SEED)[0]
    key = _symbol_draw_key(sym_id)
    state = m[off + _SITE_STATE]
    if state == _STATE_UNDRAWN:
        act_ppm = _U32.unpack_from(m, _BUGGIFY_ACTIVATE_PPM)[0]
        state = _STATE_ACTIVE if (_draw(seed, key, 0) % 1_000_000) < act_ppm else _STATE_INACTIVE
        m[off + _SITE_STATE] = state
    if state != _STATE_ACTIVE:
        return False
    calls = (_U64.unpack_from(m, off + _SITE_CALLS)[0] + 1) & _MASK
    _U64.pack_into(m, off + _SITE_CALLS, calls)
    if p is None or p < 0:
        fire_ppm = _U32.unpack_from(m, _BUGGIFY_FIRE_PPM)[0]
    else:
        fire_ppm = int(min(1.0, p) * 1_000_000 + 0.5)
    return (_draw(seed, key, calls) % 1_000_000) < fire_ppm


def buggify(name: str, p: float | None = None) -> bool:
    m = _open_region()
    if m is None or _U32.unpack_from(m, _BUGGIFY_ENABLED)[0] == 0:
        return False
    h, off = _claim_site(m, name, _KIND_BUGGIFY)
    if off < 0:
        return False
    seed = _U64.unpack_from(m, _BUGGIFY_SEED)[0]
    state = m[off + _SITE_STATE]
    if state == _STATE_UNDRAWN:
        act_ppm = _U32.unpack_from(m, _BUGGIFY_ACTIVATE_PPM)[0]
        state = _STATE_ACTIVE if (_draw(seed, h, 0) % 1_000_000) < act_ppm else _STATE_INACTIVE
        m[off + _SITE_STATE] = state
    if state != _STATE_ACTIVE:
        return False
    calls = (_U64.unpack_from(m, off + _SITE_CALLS)[0] + 1) & _MASK
    _U64.pack_into(m, off + _SITE_CALLS, calls)
    if p is None or p < 0:
        fire_ppm = _U32.unpack_from(m, _BUGGIFY_FIRE_PPM)[0]
    else:
        fire_ppm = int(min(1.0, p) * 1_000_000 + 0.5)
    return (_draw(seed, h, calls) % 1_000_000) < fire_ppm


_SLOTS_BY_NAME: dict[str, _SymbolSlot] = {}
_PENDING_SLOTS: list[_SymbolSlot] = []
_REGISTER_UNAVAILABLE = False


class _SymbolSlot:
    __slots__ = ("name", "id")

    def __init__(self, name: str) -> None:
        self.name = name
        self.id: int | None = None


def _intern_slot(name: str) -> _SymbolSlot:
    if name in _SLOTS_BY_NAME:
        raise ValueError(f"duplicate symbol {name!r}; reuse the existing handle instead")
    slot = _SymbolSlot(name)
    _SLOTS_BY_NAME[name] = slot
    _PENDING_SLOTS.append(slot)
    return slot


def _ensure_registered(base_url: str = "http://falsim") -> None:
    """Lazily registers all pending simulation objects in one batch POST /symbols call."""
    global _REGISTER_UNAVAILABLE
    if not _PENDING_SLOTS or _REGISTER_UNAVAILABLE or _open_region() is None:
        return
    batch = list(_PENDING_SLOTS)
    payload = json.dumps({"symbols": [s.name for s in batch]}).encode("utf-8")
    req = urllib.request.Request(
        f"{base_url.rstrip('/')}/symbols",
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            data = json.loads(resp.read().decode("utf-8"))
    except (OSError, urllib.error.URLError):
        _REGISTER_UNAVAILABLE = True
        return
    ids = data.get("ids")
    if not isinstance(ids, list) or len(ids) != len(batch):
        _REGISTER_UNAVAILABLE = True
        return
    for slot, sym_id in zip(batch, ids):
        slot.id = int(sym_id)
    del _PENDING_SLOTS[: len(batch)]


class Buggify:
    """First-class deterministic BUGGIFY site backed by lazy batch `POST /symbols`."""

    __slots__ = ("_slot", "_default_prob")

    def __init__(self, name: str, default_prob: float | None = None) -> None:
        self._slot = _intern_slot(name)
        self._default_prob = default_prob

    @property
    def name(self) -> str:
        return self._slot.name

    def fire(self, p: float | None = None) -> bool:
        if self._slot.id is None:
            _ensure_registered()
        prob = self._default_prob if p is None else p
        if self._slot.id is not None:
            return buggify_id(self._slot.id, self._slot.name, prob)
        return buggify(self._slot.name, prob)
