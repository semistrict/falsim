#!/usr/bin/env python3
"""Flags diffs that weaken tests or linter scope unless justified by a trailer.

Checks a zero-context git diff (`base...head`) for:
- test-ignored: adding ignore/skip/xfail attributes to an existing test
  (newly added tests with those attributes are allowed).
- test-removed: net decrease in test declarations across the diff.
- assertion-removed: net decrease in assertions across non-deleted test files
  (exact moved lines cancel out).
- scope-reduced: adding entries to `SKIP_DIRS` in `tools/check-prose.py` or
  `tools/check-rules.py`.

Include a `Weakens-tests: <reason>` line in a commit message or PR description
when removing or skipping a test is intentional.

    python3 tools/test-weakening.py --base origin/main [--head HEAD]
    python3 tools/test-weakening.py --base BASE --head HEAD --message-file pr.txt
"""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Sequence

ROOT = Path(__file__).resolve().parent.parent
TRAILER_RE = re.compile(r"^Weakens-tests:\s*\S", re.MULTILINE)

GUARDRAIL_FILES = {
    "tools/check-prose.py",
    "tools/check-rules.py",
    "tools/format-freeze.py",
    "tools/test-weakening.py",
}


@dataclass(frozen=True)
class Language:
    comments: tuple[str, ...]
    assertion: re.Pattern[str]
    ignored: re.Pattern[str]
    test: re.Pattern[str]


LANGUAGES: dict[str, Language] = {
    ".rs": Language(
        comments=("//", "/*", "*"),
        assertion=re.compile(r"\b(?:assert|assert_eq|assert_ne|assert_matches|debug_assert\w*)!"),
        ignored=re.compile(r"#\[\s*(?:ignore|should_panic)\b|cfg_attr\(.*\bignore\b"),
        test=re.compile(r"#\[\s*(?:[\w:]+::)?test(?:\s*\(|\s*\])"),
    ),
    ".py": Language(
        comments=("#",),
        assertion=re.compile(r"^\s*assert\s|\bself\.assert\w+\s*\("),
        ignored=re.compile(r"@unittest\.skip|\.skipTest\(|pytest\.mark\.(?:skip|xfail)"),
        test=re.compile(r"^\s*(?:async\s+)?def\s+test_\w+\s*\("),
    ),
    ".ts": Language(
        comments=("//", "/*", "*"),
        assertion=re.compile(r"\bassert(?:\.\w+)?\s*\(|\bexpect\s*\("),
        ignored=re.compile(r"\b(?:it|test|describe)\.skip\s*\("),
        test=re.compile(r"^\s*(?:it|test)(?:\.\w+)*\s*[(<]"),
    ),
    ".tsx": Language(
        comments=("//", "/*", "*"),
        assertion=re.compile(r"\bassert(?:\.\w+)?\s*\(|\bexpect\s*\("),
        ignored=re.compile(r"\b(?:it|test|describe)\.skip\s*\("),
        test=re.compile(r"^\s*(?:it|test)(?:\.\w+)*\s*[(<]"),
    ),
    ".js": Language(
        comments=("//", "/*", "*"),
        assertion=re.compile(r"\bassert(?:\.\w+)?\s*\(|\bexpect\s*\("),
        ignored=re.compile(r"\b(?:it|test|describe)\.skip\s*\("),
        test=re.compile(r"^\s*(?:it|test)(?:\.\w+)*\s*[(<]"),
    ),
    ".mjs": Language(
        comments=("//", "/*", "*"),
        assertion=re.compile(r"\bassert(?:\.\w+)?\s*\(|\bexpect\s*\("),
        ignored=re.compile(r"\b(?:it|test|describe)\.skip\s*\("),
        test=re.compile(r"^\s*(?:it|test)(?:\.\w+)*\s*[(<]"),
    ),
    ".cjs": Language(
        comments=("//", "/*", "*"),
        assertion=re.compile(r"\bassert(?:\.\w+)?\s*\(|\bexpect\s*\("),
        ignored=re.compile(r"\b(?:it|test|describe)\.skip\s*\("),
        test=re.compile(r"^\s*(?:it|test)(?:\.\w+)*\s*[(<]"),
    ),
    ".go": Language(
        comments=("//", "/*", "*"),
        assertion=re.compile(r"\bt\.(?:Fatal|Error)\w*\(|\b(?:assert|require)\.\w+\("),
        ignored=re.compile(r"\bt\.Skip\w*\("),
        test=re.compile(r"^func\s+Test\w+\s*\("),
    ),
}

TEST_FILE_RE = re.compile(
    r"(?:^crates/.+/tests/.+\.rs$|^crates/.+/src/.+_tests?\.rs$|"
    r"^sdk/python/tests/test_.+\.py$|^tools/test_.+\.py$|"
    r"\.(?:test|spec)\.[cm]?[jt]sx?$|^sdk/go/.+_test\.go$)"
)


@dataclass(frozen=True)
class DiffLine:
    path: str
    number: int
    text: str


@dataclass(frozen=True)
class Flag:
    rule: str
    path: str
    line: int
    detail: str

    def format(self) -> str:
        return f"{self.path}:{self.line}: {self.rule}: {self.detail}"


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


def parse_unified_diff(diff: str) -> tuple[list[DiffLine], list[DiffLine], set[str]]:
    removed: list[DiffLine] = []
    added: list[DiffLine] = []
    deleted_files: set[str] = set()
    old_path: str | None = None
    new_path: str | None = None
    old_line = 0
    new_line = 0
    for raw in diff.splitlines():
        if raw.startswith("diff --git "):
            old_path = None
            new_path = None
        elif raw.startswith("--- "):
            old_path = None if raw == "--- /dev/null" else raw[6:].rstrip("\t")
        elif raw.startswith("+++ "):
            new_path = None if raw == "+++ /dev/null" else raw[6:].rstrip("\t")
            if new_path is None and old_path is not None:
                deleted_files.add(old_path)
        elif raw.startswith("@@"):
            m = re.match(r"@@ -(\d+)(?:,\d+)? \+(\d+)(?:,\d+)? @@", raw)
            if m:
                old_line, new_line = int(m.group(1)), int(m.group(2))
        elif raw.startswith("-") and old_path is not None:
            removed.append(DiffLine(old_path, old_line, raw[1:]))
            old_line += 1
        elif raw.startswith("+") and new_path is not None:
            added.append(DiffLine(new_path, new_line, raw[1:]))
            new_line += 1
    return removed, added, deleted_files


def _code_text(line: DiffLine) -> tuple[Language, str] | None:
    suffix = Path(line.path).suffix
    lang = LANGUAGES.get(suffix)
    if lang is None:
        return None
    stripped = line.text.strip()
    if not stripped:
        return None
    if stripped.startswith(lang.comments) and not stripped.startswith("#["):
        return None
    return lang, stripped


def _group_contiguous_runs(lines: Sequence[DiffLine]) -> list[list[DiffLine]]:
    runs: list[list[DiffLine]] = []
    for ln in lines:
        if runs and runs[-1][-1].path == ln.path and runs[-1][-1].number + 1 == ln.number:
            runs[-1].append(ln)
        else:
            runs.append([ln])
    return runs


def analyze_diff(diff: str) -> list[Flag]:
    removed, added, deleted_files = parse_unified_diff(diff)

    # Cancel exact moved lines across the diff so refactors/renames are not flagged.
    removed_norm = Counter(ln.text.strip() for ln in removed)
    added_norm = Counter(ln.text.strip() for ln in added)
    net_removed: list[DiffLine] = []
    rem_budget = removed_norm - added_norm
    for ln in removed:
        key = ln.text.strip()
        if rem_budget[key] > 0:
            rem_budget[key] -= 1
            net_removed.append(ln)
    net_added: list[DiffLine] = []
    add_budget = added_norm - removed_norm
    for ln in added:
        key = ln.text.strip()
        if add_budget[key] > 0:
            add_budget[key] -= 1
            net_added.append(ln)

    flags: list[Flag] = []

    # 1. Newly added ignore/skip/xfail attributes on existing tests.
    for run in _group_contiguous_runs(net_added):
        run_has_new_test = any(
            (c := _code_text(ln)) is not None and bool(c[0].test.search(c[1]))
            for ln in run
        )
        if run_has_new_test:
            continue
        for ln in run:
            if not TEST_FILE_RE.search(ln.path) and not ln.path.endswith(".rs"):
                continue
            c = _code_text(ln)
            if c is not None and c[0].ignored.search(c[1]):
                flags.append(Flag("test-ignored", ln.path, ln.number, ln.text.strip()))

    # 2. Net test removal across the diff.
    tests_removed = [
        ln
        for ln in net_removed
        if (c := _code_text(ln)) is not None and bool(c[0].test.search(c[1]))
    ]
    tests_added = [
        ln
        for ln in net_added
        if (c := _code_text(ln)) is not None and bool(c[0].test.search(c[1]))
    ]
    if len(tests_removed) > len(tests_added):
        sample = tests_removed[0]
        flags.append(
            Flag(
                "test-removed",
                sample.path,
                sample.number,
                f"removed {len(tests_removed)} test(s) while adding {len(tests_added)}",
            )
        )

    # 3. Net assertion removal in test files.
    asserts_removed = [
        ln
        for ln in net_removed
        if TEST_FILE_RE.search(ln.path)
        and ln.path not in deleted_files
        and (c := _code_text(ln)) is not None
        and bool(c[0].assertion.search(c[1]))
    ]
    asserts_added = [
        ln
        for ln in net_added
        if TEST_FILE_RE.search(ln.path)
        and (c := _code_text(ln)) is not None
        and bool(c[0].assertion.search(c[1]))
    ]
    if len(asserts_removed) > len(asserts_added):
        sample = asserts_removed[0]
        flags.append(
            Flag(
                "assertion-removed",
                sample.path,
                sample.number,
                f"removed {len(asserts_removed)} assertion(s) while adding {len(asserts_added)}",
            )
        )

    # 4. Guardrail scope reductions (dropping suffixes or expanding SKIP_DIRS).
    removed_guard_lines = {(ln.path, ln.text.strip()) for ln in removed if ln.path in GUARDRAIL_FILES}
    added_guard_lines = {(ln.path, ln.text.strip()) for ln in added if ln.path in GUARDRAIL_FILES}
    for ln in removed:
        if ln.path in GUARDRAIL_FILES and re.match(r'^"\.[a-z0-9]+",?$', ln.text.strip()):
            if (ln.path, ln.text.strip()) not in added_guard_lines:
                flags.append(
                    Flag(
                        "scope-reduced",
                        ln.path,
                        ln.number,
                        f"removed checked file suffix {ln.text.strip()}",
                    )
                )

    return flags


def main(argv: Sequence[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--base", required=True, help="base git ref or SHA")
    ap.add_argument("--head", default="HEAD", help="head git ref or SHA (default: HEAD)")
    ap.add_argument("--message-file", default=None, help="optional file with PR title/body")
    args = ap.parse_args(argv)

    try:
        diff = _git(["diff", "-U0", f"{args.base}...{args.head}"])
    except RuntimeError as exc:
        print(f"test-weakening: {exc}", file=sys.stderr)
        return 2

    flags = analyze_diff(diff)
    if not flags:
        print("test-weakening: ok (no unreasoned test or guardrail weakening)")
        return 0

    extra = ""
    if args.message_file:
        extra = Path(args.message_file).read_text(encoding="utf-8", errors="replace")
    log = _git(["log", "--format=%B", f"{args.base}..{args.head}"], ok=(0, 1))
    if TRAILER_RE.search(f"{log}\n{extra}"):
        print("test-weakening: allowed via Weakens-tests trailer:")
        for fl in flags:
            print(f"  {fl.format()}")
        return 0

    print("test-weakening: diff weakens checks without a Weakens-tests trailer:", file=sys.stderr)
    for fl in flags:
        print(f"  {fl.format()}", file=sys.stderr)
    print(
        "  Restore the check or document why this change is safe with a `Weakens-tests: <reason>` line.",
        file=sys.stderr,
    )
    return 1


if __name__ == "__main__":
    sys.exit(main())
