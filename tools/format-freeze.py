#!/usr/bin/env python3
"""Refuses changes that break Falsim's frozen recording or snapshot formats.

Golden format samples live under `crates/falsim-core/tests/formats/` (pinned
in `crates/falsim-core/tests/formats.rs`), and format version constants are
declared in the workspace crates. A change may add golden samples for a new
version and raise current format versions. It may not:

- corpus-changed: modify, delete, or move any existing file under
  `crates/falsim-core/tests/formats/`.
- version-lowered: lower a current format version constant.
- oldest-raised: raise `OLDEST_MANIFEST_VERSION`, dropping legacy decoding.
- constant-removed: remove a tracked format version constant.

Include a `Breaks-format: <reason>` line in a commit message or PR description
when an intentional, reviewed format break is required.

    python3 tools/format-freeze.py --base origin/main [--head HEAD | --worktree]
    python3 tools/format-freeze.py --base BASE --head HEAD --message-file pr.txt
"""

from __future__ import annotations

import argparse
import hashlib
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Callable, Sequence

ROOT = Path(__file__).resolve().parent.parent
CORPUS_DIR = "crates/falsim-core/tests/formats/"
# Require a nonblank reason on the same line (horizontal whitespace only).
TRAILER_RE = re.compile(r"^Breaks-format:[ \t]+\S", re.MULTILINE)

# Current format version constants (public or private) that must never decrease
# or disappear.
MONOTONIC_CURRENT_CONSTS: list[tuple[str, str]] = [
    ("crates/falsim-store/src/lib.rs", "STORE_VERSION"),
    ("crates/falsim-core/src/keyframes.rs", "KEYFRAME_VERSION"),
    ("crates/falsim-core/src/frame_strip.rs", "FRAME_STRIP_VERSION"),
    ("crates/falsim-core/src/cluster.rs", "CKF_VERSION"),
    ("crates/falsim-core/src/cluster_session.rs", "SAVED_SNAP_VERSION"),
    ("crates/falsim-core/src/explore.rs", "COVERAGE_DIGEST_VERSION"),
    ("crates/falsim-core/src/explore.rs", "PERSISTED_CORPUS_VERSION"),
    ("crates/falsim-core/src/explore.rs", "MINIMIZED_REPRODUCER_VERSION"),
    ("crates/falsim-trace/src/lib.rs", "TRACE_VERSION"),
    ("crates/falsim-trace/src/manifest.rs", "MANIFEST_VERSION"),
    ("crates/falsim-trace/src/net_log.rs", "NET_LOG_VERSION"),
    ("crates/falsim-trace/src/cluster.rs", "CLUSTER_MANIFEST_VERSION"),
    ("crates/falsim-vmm/src/coverage.rs", "HDR_VERSION"),
    ("crates/falsim-vmm/src/coverage.rs", "SYSCALL_COV_VERSION"),
    ("crates/falsim-vmm/src/pv.rs", "INTERFACE_VERSION"),
]

# Oldest-supported version constants that must never increase or disappear.
MONOTONIC_OLDEST_CONSTS: list[tuple[str, str]] = [
    ("crates/falsim-trace/src/manifest.rs", "OLDEST_MANIFEST_VERSION"),
]


def _git(args: Sequence[str], *, root: Path = ROOT, ok: tuple[int, ...] = (0,)) -> str:
    proc = subprocess.run(
        ["git", "-c", "core.quotePath=false", *args],
        cwd=root,
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode not in ok:
        raise RuntimeError(f"git {' '.join(args)} failed: {proc.stderr.strip()}")
    return proc.stdout


def _git_blob_sha1(data: bytes) -> str:
    header = f"blob {len(data)}\0".encode("ascii")
    return hashlib.sha1(header + data).hexdigest()


def list_corpus_blobs(tree: str, *, root: Path = ROOT) -> dict[str, str]:
    out = _git(["ls-tree", "-r", tree, "--", CORPUS_DIR], root=root)
    blobs: dict[str, str] = {}
    for line in out.splitlines():
        meta, path = line.split("\t", 1)
        blobs[path] = meta.split()[2]
    return blobs


def list_worktree_corpus_blobs(*, root: Path = ROOT) -> dict[str, str]:
    corpus_root = root / CORPUS_DIR
    blobs: dict[str, str] = {}
    if not corpus_root.is_dir():
        return blobs
    for dirpath, dirnames, filenames in os.walk(corpus_root):
        dirnames.sort()
        base = Path(dirpath)
        for name in sorted(filenames):
            file_path = base / name
            if file_path.is_file():
                rel = file_path.relative_to(root).as_posix()
                blobs[rel] = _git_blob_sha1(file_path.read_bytes())
    return blobs


def parse_const_u32(source: str, const_name: str) -> int | None:
    pattern = re.compile(
        rf"^\s*(?:pub(?:\([^)]*\))?\s+)?const\s+{re.escape(const_name)}\s*:\s*(?:u32|u64|usize)\s*=\s*(\d+)\s*;",
        re.MULTILINE,
    )
    match = pattern.search(source)
    return int(match.group(1)) if match else None


def read_file_at_tree(tree: str, rel_path: str, *, root: Path = ROOT) -> str | None:
    proc = subprocess.run(
        ["git", "show", f"{tree}:{rel_path}"],
        cwd=root,
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        return None
    return proc.stdout


def read_worktree_file(rel_path: str, *, root: Path = ROOT) -> str | None:
    path = root / rel_path
    if not path.is_file():
        return None
    return path.read_text(encoding="utf-8", errors="replace")


def check_corpus_diff(base_blobs: dict[str, str], head_blobs: dict[str, str]) -> list[str]:
    issues: list[str] = []
    for path, base_blob in sorted(base_blobs.items()):
        head_blob = head_blobs.get(path)
        if head_blob is None:
            issues.append(f"{path}: corpus-changed (deleted)")
        elif head_blob != base_blob:
            issues.append(f"{path}: corpus-changed (modified)")
    return issues


def check_version_constants(
    read_base: Callable[[str], str | None],
    read_head: Callable[[str], str | None],
) -> list[str]:
    issues: list[str] = []
    for rel_path, const_name in MONOTONIC_CURRENT_CONSTS:
        base_src = read_base(rel_path)
        if base_src is None:
            continue
        base_val = parse_const_u32(base_src, const_name)
        if base_val is None:
            continue
        head_src = read_head(rel_path)
        head_val = parse_const_u32(head_src, const_name) if head_src is not None else None
        if head_val is None:
            issues.append(f"{rel_path}: {const_name}: constant-removed (was {base_val})")
        elif head_val < base_val:
            issues.append(
                f"{rel_path}: {const_name}: version-lowered ({base_val} -> {head_val})"
            )

    for rel_path, const_name in MONOTONIC_OLDEST_CONSTS:
        base_src = read_base(rel_path)
        if base_src is None:
            continue
        base_val = parse_const_u32(base_src, const_name)
        if base_val is None:
            continue
        head_src = read_head(rel_path)
        head_val = parse_const_u32(head_src, const_name) if head_src is not None else None
        if head_val is None:
            issues.append(f"{rel_path}: {const_name}: constant-removed (was {base_val})")
        elif head_val > base_val:
            issues.append(
                f"{rel_path}: {const_name}: oldest-raised ({base_val} -> {head_val})"
            )
    return issues


def check_range(base: str, head: str, *, worktree: bool = False, root: Path = ROOT) -> list[str]:
    # Compare against merge-base(base, head) so upstream commits on base never
    # look like changes made by the PR branch.
    fork = _git(["merge-base", base, head], root=root).strip()
    if worktree:
        head_blobs = list_worktree_corpus_blobs(root=root)
        head_reader: Callable[[str], str | None] = lambda p: read_worktree_file(p, root=root)
    else:
        head_blobs = list_corpus_blobs(head, root=root)
        head_reader = lambda p: read_file_at_tree(head, p, root=root)
    issues = check_corpus_diff(list_corpus_blobs(fork, root=root), head_blobs)
    issues.extend(
        check_version_constants(
            lambda p: read_file_at_tree(fork, p, root=root),
            head_reader,
        )
    )
    return issues


def collect_messages(base: str, head: str, extra_message: str, *, root: Path = ROOT) -> str:
    log = _git(["log", "--format=%B", f"{base}..{head}"], root=root, ok=(0, 1))
    return f"{log}\n{extra_message}"


def main(argv: Sequence[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--base", required=True, help="base git ref or SHA")
    ap.add_argument("--head", default="HEAD", help="head git ref or SHA (default: HEAD)")
    ap.add_argument(
        "--worktree",
        action="store_true",
        help="compare merge-base(base, HEAD) against the live working tree (catches uncommitted edits)",
    )
    ap.add_argument("--message-file", default=None, help="optional file with PR title/body")
    args = ap.parse_args(argv)

    try:
        issues = check_range(args.base, args.head, worktree=args.worktree)
    except RuntimeError as exc:
        print(f"format-freeze: {exc}", file=sys.stderr)
        return 2

    if not issues:
        print("format-freeze: ok (no frozen golden formats or version floors broken)")
        return 0

    extra = ""
    if args.message_file:
        extra = Path(args.message_file).read_text(encoding="utf-8", errors="replace")
    messages = collect_messages(args.base, args.head, extra)
    if TRAILER_RE.search(messages):
        print("format-freeze: allowed via Breaks-format trailer:")
        for issue in issues:
            print(f"  {issue}")
        return 0

    print("format-freeze: breaks frozen recording format without a Breaks-format trailer:", file=sys.stderr)
    for issue in issues:
        print(f"  {issue}", file=sys.stderr)
    print(
        "  Add a new version and keep existing samples under crates/falsim-core/tests/formats/, "
        "or document an agreed break with a `Breaks-format: <reason>` line.",
        file=sys.stderr,
    )
    return 1


if __name__ == "__main__":
    sys.exit(main())
