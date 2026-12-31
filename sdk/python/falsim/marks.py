# SPDX-License-Identifier: MIT
"""Assertions, test marks, and schedule points written to ``/dev/falsim``
(or ``/falsim/mark`` inside nested VMs).

Outside Falsim neither device exists and every call is a fast no-op.
"""

from __future__ import annotations

import os
import threading
from typing import Callable, Optional

DEVICES = ("/dev/falsim", "/falsim/mark")
PREFIX = "falsim-sdk 1"
LINE_MAX = 4000

PASS = "pass"
FAIL = "fail"
SKIP = "skip"

_lock = threading.Lock()
_sent: set[str] = set()
_fd: Optional[int] = None
_opened = False


def _reset_after_fork() -> None:
    global _lock
    _lock = threading.Lock()


if hasattr(os, "register_at_fork"):
    os.register_at_fork(after_in_child=_reset_after_fork)


def _device() -> Optional[int]:
    global _fd, _opened
    with _lock:
        if not _opened:
            _opened = True
            for path in DEVICES:
                try:
                    _fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CLOEXEC)
                    break
                except OSError:
                    _fd = None
        return _fd


def _say(words: str) -> None:
    fd = _device()
    if fd is None:
        return
    line = f"{PREFIX} {words}".replace("\r", " ").replace("\n", " ").encode()[:LINE_MAX] + b"\n"
    try:
        os.write(fd, line)
    except OSError:
        pass


def _say_once(key: str, words: Callable[[], str]) -> None:
    if _device() is None:
        return
    with _lock:
        if key in _sent:
            return
        _sent.add(key)
    _say(words())


def _with(words: str, message: str) -> str:
    return f"{words} {message}" if message else words


def always(cond: bool, id: str, message: str = "") -> bool:
    """Assert that ``cond`` holds every time execution reaches this site."""
    if cond:
        _say_once(f"always pass {id}", lambda: f"always pass {id}")
    else:
        _say_once(f"always fail {id}", lambda: _with(f"always fail {id}", message))
    return bool(cond)


def sometimes(cond: bool, id: str) -> bool:
    """Record that some run should make ``cond`` true at this site."""
    words = f"sometimes {'hit' if cond else 'miss'} {id}"
    _say_once(words, lambda: words)
    return bool(cond)


def unreachable(id: str, message: str = "") -> None:
    """Mark a branch that no run should ever execute."""
    _say_once(f"unreachable {id}", lambda: _with(f"unreachable {id}", message))


def point() -> None:
    """Emit a zero-byte schedule point on ``/dev/falsim``."""
    fd = _device()
    if fd is None:
        return
    try:
        os.write(fd, b"")
    except OSError:
        pass


def test_begin(name: str) -> None:
    """Mark the start of a named test."""
    _say(f"test-begin {name}")


def test_end(name: str, result: str) -> None:
    """Mark the end of a named test with ``PASS``, ``FAIL``, or ``SKIP``."""
    _say(f"test-end {result} {name}")
