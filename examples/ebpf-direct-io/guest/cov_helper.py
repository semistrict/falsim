"""Minimal /dev/falsim-cov state_tag and buggify helper for storage.py."""

from __future__ import annotations

import mmap
import os
import struct

_CONTROL_LEN = 0x28000
_MAGIC = int.from_bytes(b"FCOV", "little")
_VERSION = 3
_BUGGIFY_ENABLED = 8
_BUGGIFY_ACTIVATE_PPM = 12
_BUGGIFY_FIRE_PPM = 16
_BUGGIFY_SEED = 24
_NAMES_USED = 32
_STATE_SLOTS = 32
_STATE_ACTIVE_OFFSET = 128
_STATE_SLOTS_OFFSET = 160
_SITES_OFFSET = 0x1000
_SITE_SIZE = 32
_SITES = 1024
_NAMES_OFFSET = 0x9000
_NAMES_LEN = 0x7000
_KIND_BUGGIFY = 2
_STATE_UNDRAWN = 0
_STATE_INACTIVE = 1
_STATE_ACTIVE = 2
_NO_NAME = 0xFFFFFFFF
_MASK = (1 << 64) - 1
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
    _U64.pack_into(m, _STATE_SLOTS_OFFSET + slot * 8, value & _MASK)
    active = _U32.unpack_from(m, _STATE_ACTIVE_OFFSET)[0]
    _U32.pack_into(m, _STATE_ACTIVE_OFFSET, active | (1 << slot))


def buggify(name: str, p: float | None = None) -> bool:
    m = _open_region()
    if m is None:
        return False
    entry = _SITES_CACHE.get(name)
    if entry is None:
        h = _name_hash(name)
        name_bytes = name.encode("utf-8")
        off = -1
        for i in range(_SITES):
            slot_off = _SITES_OFFSET + i * _SITE_SIZE
            cur = _U64.unpack_from(m, slot_off)[0]
            if cur == h:
                off = slot_off
                break
            if cur == 0:
                used = _U32.unpack_from(m, _NAMES_USED)[0]
                if used + len(name_bytes) <= _NAMES_LEN:
                    m[_NAMES_OFFSET + used : _NAMES_OFFSET + used + len(name_bytes)] = name_bytes
                    _U32.pack_into(m, _NAMES_USED, used + len(name_bytes))
                    name_off, name_len = used, len(name_bytes)
                else:
                    name_off, name_len = _NO_NAME, 0
                struct.pack_into(
                    "<QIHBBQQ", m, slot_off, h, name_off, name_len, _KIND_BUGGIFY, _STATE_UNDRAWN, 0, 0
                )
                off = slot_off
                break
        entry = (h, off)
        _SITES_CACHE[name] = entry
    h, off = entry
    if off < 0 or _U32.unpack_from(m, _BUGGIFY_ENABLED)[0] == 0:
        return False
    calls = _U64.unpack_from(m, off + 16)[0] + 1
    _U64.pack_into(m, off + 16, calls)
    state = m[off + 15]
    seed = _U64.unpack_from(m, _BUGGIFY_SEED)[0]
    if state == _STATE_UNDRAWN:
        act_ppm = _U32.unpack_from(m, _BUGGIFY_ACTIVATE_PPM)[0]
        state = _STATE_ACTIVE if (_draw(seed, h, 0) % 1_000_000) < act_ppm else _STATE_INACTIVE
        m[off + 15] = state
    if state != _STATE_ACTIVE:
        return False
    fire_ppm = _U32.unpack_from(m, _BUGGIFY_FIRE_PPM)[0] if p is None else int(p * 1_000_000)
    if (_draw(seed, h, calls) % 1_000_000) < fire_ppm:
        hits = _U64.unpack_from(m, off + 24)[0] + 1
        _U64.pack_into(m, off + 24, hits)
        return True
    return False
