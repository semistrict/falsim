#!/usr/bin/env python3
"""Flags diffs that weaken tests or linter scope unless justified by a trailer.

Checks a zero-context git diff (`base...head`) for:
- test-ignored: adding ignore/skip/xfail attributes to an existing test
  (genuinely new tests with those attributes are allowed).
- test-removed: net decrease in active test declarations across the diff.
- assertion-removed: net decrease in assertions across non-deleted test files
  (exact moved lines cancel out).
- scope-reduced: adding entries to `SKIP_DIRS` or removing entries from
  `CHECKED_SUFFIXES` in `tools/check-prose.py` or `tools/check-rules.py`.

Include a `Weakens-tests: <reason>` line in a commit message or PR description
when removing or skipping a test is intentional.

    python3 tools/test-weakening.py --base origin/main [--head HEAD]
    python3 tools/test-weakening.py --base BASE --head HEAD --message-file pr.txt
"""

from __future__ import annotations

import argparse
import ast
import re
import subprocess
import sys
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Sequence

ROOT = Path(__file__).resolve().parent.parent
# Require a nonblank reason on the same line (horizontal whitespace only).
TRAILER_RE = re.compile(r"^Weakens-tests:[ \t]+\S", re.MULTILINE)

GUARDRAIL_SCOPE_FILES = {
    "tools/check-prose.py",
    "tools/check-rules.py",
}


@dataclass(frozen=True)
class Language:
    comments: tuple[str, ...]
    assertion: re.Pattern[str]
    ignored: re.Pattern[str]
    test: re.Pattern[str]
    definition: re.Pattern[str]


JS_TS_LANG = Language(
    comments=("//", "/*", "*"),
    assertion=re.compile(r"\bassert(?:\.\w+)?\s*\(|\bexpect\s*\("),
    ignored=re.compile(r"\b(?:it|test|describe)\.skip\s*\("),
    # `.skip(` is NOT an active test declaration.
    test=re.compile(r"^\s*(?:it|test)(?!\.skip\b)(?:\.\w+)*\s*[(<]"),
    definition=re.compile(r"""^\s*(?:it|test|describe)(?:\.\w+)*\s*\(\s*(['"`])(?P<name>[^'"`]+)\1"""),
)

LANGUAGES: dict[str, Language] = {
    ".rs": Language(
        comments=("//", "/*", "*"),
        assertion=re.compile(r"\b(?:assert|assert_eq|assert_ne|assert_matches|debug_assert\w*)!"),
        ignored=re.compile(r"#\[\s*(?:ignore|should_panic)\b|cfg_attr\(.*\bignore\b"),
        test=re.compile(r"#\[\s*(?:[\w:]+::)?test(?:\s*\(|\s*\])"),
        definition=re.compile(r"\bfn\s+(?P<name>\w+)"),
    ),
    ".py": Language(
        comments=("#",),
        assertion=re.compile(r"^\s*assert\s|\bself\.assert\w+\s*\("),
        ignored=re.compile(r"@unittest\.skip|\.skipTest\(|pytest\.mark\.(?:skip|xfail)"),
        test=re.compile(r"^\s*(?:async\s+)?def\s+test_\w+\s*\("),
        definition=re.compile(r"^\s*(?:async\s+)?def\s+(?P<name>\w+)"),
    ),
    ".ts": JS_TS_LANG,
    ".tsx": JS_TS_LANG,
    ".js": JS_TS_LANG,
    ".mjs": JS_TS_LANG,
    ".cjs": JS_TS_LANG,
    ".go": Language(
        comments=("//", "/*", "*"),
        assertion=re.compile(r"\bt\.(?:Fatal|Error)\w*\(|\b(?:assert|require)\.\w+\("),
        ignored=re.compile(r"\bt\.Skip\w*\("),
        test=re.compile(r"^func\s+Test\w+\s*\("),
        definition=re.compile(r"^func\s+(?P<name>\w+)"),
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


def _eval_string_collection(expr: ast.expr | None) -> set[str] | None:
    """Evaluates static set/list/tuple/frozenset string collection literals."""
    if isinstance(expr, (ast.Set, ast.List, ast.Tuple)):
        items: set[str] = set()
        for elt in expr.elts:
            if not (isinstance(elt, ast.Constant) and isinstance(elt.value, str)):
                return None
            items.add(elt.value)
        return items
    if (
        isinstance(expr, ast.Call)
        and isinstance(expr.func, ast.Name)
        and expr.func.id in ("set", "frozenset", "list", "tuple")
        and not expr.keywords
    ):
        if len(expr.args) == 0:
            return set()
        if len(expr.args) == 1:
            return _eval_string_collection(expr.args[0])
    return None


def _extract_string_set_assignment(source: str | None, var_name: str) -> set[str] | None:
    """Parses a top-level string collection assignment (`set()`, `frozenset(...)`,
    `{...}`, `[...]`, `(...)`) via AST. Returns None if missing or dynamic."""
    if not source:
        return None
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return None
    for stmt in tree.body:
        target_name: str | None = None
        value: ast.expr | None = None
        if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name):
            target_name = stmt.targets[0].id
            value = stmt.value
        elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name):
            target_name = stmt.target.id
            value = stmt.value
        if target_name != var_name:
            continue
        return _eval_string_collection(value)
    return None


def _defined_names_in_lines(lines: Sequence[DiffLine]) -> set[str]:
    names: set[str] = set()
    for ln in lines:
        c = _code_text(ln)
        if c is not None:
            m = c[0].definition.search(c[1])
            if m:
                names.add(m.group("name"))
    return names


def _is_newly_added_ignored_test(
    run: Sequence[DiffLine],
    idx: int,
    removed_names: set[str],
    old_file_names: dict[str, set[str]],
    old_file: Callable[[str], str | None],
) -> bool:
    """Returns True ONLY when `run[idx]` ignores/skips a brand-new test whose
    name did not exist in `removed` or in the pre-change file."""
    ln = run[idx]
    c = _code_text(ln)
    if c is None:
        return False
    lang, text = c

    def _existed_before(name: str) -> bool:
        if name in removed_names:
            return True
        if ln.path not in old_file_names:
            prev_text = old_file(ln.path) or ""
            prev_lines = [DiffLine(ln.path, 0, raw) for raw in prev_text.splitlines()]
            old_file_names[ln.path] = _defined_names_in_lines(prev_lines)
        return name in old_file_names[ln.path]

    # Inline skip declaration on the same line (e.g. `it.skip("brand new", ...)`).
    own_def = lang.definition.search(text)
    if own_def:
        return not _existed_before(own_def.group("name"))

    # Attribute/decorator-style ignore (`#[ignore]`, `#[should_panic]`, `@unittest.skip`,
    # `@pytest.mark.skip`): inspect the immediately owned definition in the same run.
    definitions = [
        j
        for j, cand in enumerate(run)
        if (cc := _code_text(cand)) is not None and cc[0].definition.search(cc[1])
    ]
    if text.startswith(("#[", "@")):
        own = next((d for d in definitions if d > idx), None)
    else:
        own = next((d for d in reversed(definitions) if d < idx), None)
    if own is None:
        return False
    start = max((d + 1 for d in definitions if d < own), default=0)
    own_code = _code_text(run[own])
    assert own_code is not None
    own_match = own_code[0].definition.search(own_code[1])
    assert own_match is not None
    has_test_header = any(
        (hc := _code_text(h)) is not None and bool(hc[0].test.search(hc[1]))
        for h in run[start : own + 1]
    )
    return has_test_header and not _existed_before(own_match.group("name"))


def analyze_diff(
    diff: str,
    *,
    old_file: Callable[[str], str | None] = lambda _p: None,
    new_file: Callable[[str], str | None] = lambda _p: None,
) -> list[Flag]:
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

    # 1. Newly added ignore/skip/xfail attributes on existing tests (checked
    # individually per test definition so an adjacent new test never hides a
    # skipped existing test).
    removed_names = _defined_names_in_lines(removed)
    old_file_names: dict[str, set[str]] = {}
    for run in _group_contiguous_runs(net_added):
        for idx, ln in enumerate(run):
            if not TEST_FILE_RE.search(ln.path) and not ln.path.endswith(".rs"):
                continue
            c = _code_text(ln)
            if c is None or not c[0].ignored.search(c[1]):
                continue
            if _is_newly_added_ignored_test(run, idx, removed_names, old_file_names, old_file):
                continue
            flags.append(Flag("test-ignored", ln.path, ln.number, ln.text.strip()))

    # 2. Net active test removal across the diff.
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

    # 4. Guardrail scope reductions: compare actual SKIP_DIRS and CHECKED_SUFFIXES
    # assignments between base and head revisions (fail-closed if an existing
    # collection becomes dynamic or disappears).
    touched_guardrails = {
        ln.path for ln in (*removed, *added) if ln.path in GUARDRAIL_SCOPE_FILES
    }
    for rel_path in sorted(touched_guardrails):
        old_src = old_file(rel_path)
        new_src = new_file(rel_path)
        old_skip = _extract_string_set_assignment(old_src, "SKIP_DIRS")
        new_skip = _extract_string_set_assignment(new_src, "SKIP_DIRS")
        if old_skip is not None:
            if new_skip is None:
                flags.append(
                    Flag(
                        "scope-reduced",
                        rel_path,
                        1,
                        "SKIP_DIRS was removed or is no longer a statically checkable string collection",
                    )
                )
            else:
                for added_dir in sorted(new_skip - old_skip):
                    flags.append(
                        Flag(
                            "scope-reduced",
                            rel_path,
                            1,
                            f"added {added_dir!r} to SKIP_DIRS",
                        )
                    )
        old_suffixes = _extract_string_set_assignment(old_src, "CHECKED_SUFFIXES")
        new_suffixes = _extract_string_set_assignment(new_src, "CHECKED_SUFFIXES")
        if old_suffixes is not None:
            if new_suffixes is None:
                flags.append(
                    Flag(
                        "scope-reduced",
                        rel_path,
                        1,
                        "CHECKED_SUFFIXES was removed or is no longer a statically checkable string collection",
                    )
                )
            else:
                for dropped in sorted(old_suffixes - new_suffixes):
                    flags.append(
                        Flag(
                            "scope-reduced",
                            rel_path,
                            1,
                            f"removed {dropped!r} from CHECKED_SUFFIXES",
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
        fork = _git(["merge-base", args.base, args.head]).strip()
        diff = _git(["diff", "-U0", f"{fork}..{args.head}"])
    except RuntimeError as exc:
        print(f"test-weakening: {exc}", file=sys.stderr)
        return 2

    flags = analyze_diff(
        diff,
        old_file=lambda p: read_file_at_tree(fork, p),
        new_file=lambda p: read_file_at_tree(args.head, p),
    )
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
