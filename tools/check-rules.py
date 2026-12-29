#!/usr/bin/env python3
"""Mechanical convention checks for Falsim.

Enforces repository conventions that otherwise slip through review:

1. ts-filename-case: .ts/.tsx modules use lowerCamelCase filenames (with a
   frozen legacy allowlist ratchet and exemptions for configs, declarations,
   generated files, TanStack file routes, and example scripts).
2. no-embedded-source: bans inline multi-line scripts in Python string literals
   and interpreter heredocs in shell/Nix scripts.
3. no-raw-host-fs-path: enforces centralized host path resolution
   (`resolve_path` in crates/falsim-core/src/cluster_grpc.rs and `_host_path`
   in sdk/python/falsim/).
4. require-suppression-reason: requires a justification comment on Python
   (`# noqa`, `# type: ignore`) and TS/JS (`@ts-expect-error`, `@ts-ignore`,
   `@ts-nocheck`, `eslint-disable`, `oxlint-disable`) suppressions.
5. python-dataclass-kw-only: requires `@dataclass(kw_only=True)` for new public
   dataclasses in sdk/python/falsim/ and locks positional field prefixes for
   legacy backwards-compatible dataclasses.

    python3 tools/check-rules.py               # whole tree + allowlist ratchet
    python3 tools/check-rules.py path1 path2   # targeted files
"""

from __future__ import annotations

import argparse
import ast
import io
import json
import re
import sys
import tokenize
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, Sequence

ROOT = Path(__file__).resolve().parent.parent
ALLOWLIST_PATH = Path(__file__).resolve().parent / "check-rules-allowlist.json"

SKIP_DIRS = {
    ".git",
    ".jj",
    ".t3",
    "target",
    "vendor",
    "result",
    "__pycache__",
    ".mypy_cache",
    "node_modules",
    ".output",
    ".tanstack",
    ".nitro",
    "dist",
    "_proto",
}

LOWER_CAMEL_RE = re.compile(r"^[a-z][a-zA-Z0-9]*$")
TS_SUFFIX_STRIP_RE = re.compile(
    r"(?:\.(?:browser|integration))?\.(?:test|spec|stories|story)$"
)
TS_EXEMPT_NAME_RE = re.compile(
    r"(?:\.config\.m?c?ts|\.d(?:\.[a-z0-9_-]+)?\.ts|\.gen\.ts)$", re.IGNORECASE
)

INTERPRETER_HEREDOC_RE = re.compile(
    r"(?:^|[;&|()]|\benv\s+)\s*(?:python3?|node|sh|bash|zsh|perl|ruby|awk)\b[^\n]*<<-?\s*['\"]?[A-Za-z_][A-Za-z0-9_]*['\"]?"
)
SHEBANG_RE = re.compile(r"(?m)^#!\s*/")
PY_CODE_SIG_RE = re.compile(
    r"(?m)(?:^\s*(?:import |from \w+ import |def \w+\(|class \w+[:(]|"
    r"function \w+\(|export (?:default |const |function )|const \w+\s*=|"
    r"set -[euo]|package main\b|fn main\s*\(|CREATE TABLE\b|"
    r"SELECT .+ FROM\b|<!DOCTYPE html|<html\b))"
)

PY_NOQA_RE = re.compile(
    r"^#\s*noqa(?:\s*:\s*[A-Za-z0-9_]+(?:\s*,\s*[A-Za-z0-9_]+)*)?(.*)$", re.IGNORECASE
)
PY_TYPE_IGNORE_RE = re.compile(
    r"^#\s*type:\s*ignore(?:\[[^\]]+\])?(.*)$", re.IGNORECASE
)
PY_DIRECTIVE_ONLY_RE = re.compile(
    r"^#\s*(?:noqa\b|type:\s*ignore\b|pylint:\s*|ruff:\s*|pyright:\s*)",
    re.IGNORECASE,
)

JS_DISABLE_RE = re.compile(
    r"^\s*\*?\s*(?:eslint|oxlint)-disable(?:-next-line|-line)?\b(.*)$",
    re.DOTALL,
)
JS_TS_DIRECTIVE_RE = re.compile(
    r"^\s*\*?\s*@ts-(?:expect-error|ignore|nocheck)(?![\w-])(.*)$",
    re.DOTALL,
)
JS_DIRECTIVE_ONLY_RE = re.compile(
    r"^\s*\*?\s*(?:(?:eslint|oxlint)-(?:disable|enable)|@ts-(?:expect-error|ignore|nocheck))\b"
)

RUST_FS_CALL_RE = re.compile(r"\b(?:std::)?fs::([A-Za-z_][A-Za-z0-9_:]*)\s*\(([^)]*)\)")
RUST_RAW_PATH_ARG_RE = re.compile(
    r"\b(?:p|req|params)\.[a-z0-9_]*path\b|\bPathBuf::from\s*\(|\bPath::new\s*\("
)


@dataclass(frozen=True)
class Violation:
    path: str
    line: int
    rule: str
    message: str

    def format(self) -> str:
        return f"{self.path}:{self.line}: {self.rule}: {self.message}"


def load_allowlist(path: Path = ALLOWLIST_PATH) -> dict:
    if not path.is_file():
        return {}
    return json.loads(path.read_text(encoding="utf-8"))


def rel_posix(path: Path, root: Path = ROOT) -> str:
    resolved = path.resolve()
    root_resolved = root.resolve()
    if resolved.is_relative_to(root_resolved):
        return resolved.relative_to(root_resolved).as_posix()
    return path.as_posix()


def check_ts_filename(rel: str, allowlist: set[str]) -> list[Violation]:
    if not rel.endswith((".ts", ".tsx")):
        return []
    name = Path(rel).name
    if TS_EXEMPT_NAME_RE.search(name):
        return []
    if rel.startswith("ui/src/routes/") or rel.startswith("examples/"):
        return []
    stem = name[:-4] if name.endswith(".tsx") else name[:-3]
    stem = TS_SUFFIX_STRIP_RE.sub("", stem)
    if LOWER_CAMEL_RE.match(stem):
        return []
    if rel in allowlist:
        return []
    return [
        Violation(
            rel,
            1,
            "ts-filename-case",
            f"TypeScript filename {name!r} must use lowerCamelCase (stem {stem!r})",
        )
    ]


def check_embedded_source_script(rel: str, text: str, allowlist: set[str]) -> list[Violation]:
    if rel in allowlist:
        return []
    violations: list[Violation] = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        stripped = line.lstrip()
        if stripped.startswith("#"):
            continue
        code = stripped.split(" #", 1)[0]
        if INTERPRETER_HEREDOC_RE.search(code):
            violations.append(
                Violation(
                    rel,
                    lineno,
                    "no-embedded-source",
                    "inline interpreter heredoc is disallowed; move the script to a standalone file",
                )
            )
    return violations


def check_embedded_source_python(rel: str, text: str, allowlist: set[str]) -> list[Violation]:
    if rel in allowlist or rel in ("tools/check-rules.py", "tools/test_check_rules.py"):
        return []
    try:
        tree = ast.parse(text, filename=rel)
    except SyntaxError:
        return []

    docstrings: set[int] = set()
    for node in ast.walk(tree):
        if isinstance(
            node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)
        ):
            if (
                node.body
                and isinstance(node.body[0], ast.Expr)
                and isinstance(node.body[0].value, ast.Constant)
                and isinstance(node.body[0].value.value, str)
            ):
                docstrings.add(id(node.body[0].value))

    violations: list[Violation] = []
    for node in ast.walk(tree):
        if (
            isinstance(node, ast.Constant)
            and isinstance(node.value, str)
            and id(node) not in docstrings
        ):
            lines = node.value.splitlines()
            if len(lines) < 3:
                continue
            if SHEBANG_RE.search(node.value) or len(PY_CODE_SIG_RE.findall(node.value)) >= 2:
                violations.append(
                    Violation(
                        rel,
                        node.lineno,
                        "no-embedded-source",
                        "multi-line embedded source code literal is disallowed; store it in a standalone file",
                    )
                )
    return violations


def check_python_fspath(rel: str, text: str) -> list[Violation]:
    if not rel.startswith("sdk/python/falsim/") or "/_proto/" in rel:
        return []
    try:
        tree = ast.parse(text, filename=rel)
    except SyntaxError:
        return []

    violations: list[Violation] = []

    def visit(node: ast.AST, in_host_path: bool) -> None:
        next_in_host_path = in_host_path or (
            isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
            and node.name == "_host_path"
        )
        if isinstance(node, ast.Call) and not next_in_host_path:
            is_fspath = (
                isinstance(node.func, ast.Attribute)
                and node.func.attr == "fspath"
                and isinstance(node.func.value, ast.Name)
                and node.func.value.id == "os"
            ) or (isinstance(node.func, ast.Name) and node.func.id == "fspath")
            if is_fspath:
                violations.append(
                    Violation(
                        rel,
                        node.lineno,
                        "no-raw-host-fs-path",
                        "route host paths through Cluster._host_path() instead of calling os.fspath() directly",
                    )
                )
        for child in ast.iter_child_nodes(node):
            visit(child, next_in_host_path)

    visit(tree, False)
    return violations


def check_rust_cluster_grpc_fs(rel: str, text: str) -> list[Violation]:
    if rel != "crates/falsim-core/src/cluster_grpc.rs":
        return []
    lines = text.splitlines()
    start_idx = 0
    end_idx = len(lines)
    for idx, line in enumerate(lines):
        if line.startswith("fn handle_worker_op("):
            start_idx = idx
            break
    for idx in range(start_idx, len(lines)):
        if re.match(r"^#\[cfg\((?:test|all\(test\b)", lines[idx].strip()):
            end_idx = idx
            break

    violations: list[Violation] = []
    for idx in range(start_idx, end_idx):
        raw_line = lines[idx]
        code = raw_line.split("//", 1)[0]
        match = RUST_FS_CALL_RE.search(code)
        if not match:
            continue
        window = lines[max(start_idx, idx - 2) : idx + 1]
        if any("host-path-ok:" in w for w in window):
            continue
        args = match.group(2)
        if RUST_RAW_PATH_ARG_RE.search(args):
            violations.append(
                Violation(
                    rel,
                    idx + 1,
                    "no-raw-host-fs-path",
                    "std::fs call passes raw request/unnormalized path; resolve through resolve_path() first",
                )
            )
            continue
        lookback = "\n".join(lines[max(start_idx, idx - 35) : idx + 1])
        if "resolve_path(" not in lookback:
            violations.append(
                Violation(
                    rel,
                    idx + 1,
                    "no-raw-host-fs-path",
                    "std::fs call in cluster_grpc RPC handler without nearby resolve_path() or `// host-path-ok: <reason>`",
                )
            )
    return violations


def _py_has_reason(comment: str, lines: list[str], lineno: int) -> bool:
    for pattern in (PY_NOQA_RE, PY_TYPE_IGNORE_RE):
        m = pattern.match(comment)
        if not m:
            continue
        tail = m.group(1).strip()
        if tail.startswith(("--", "#", ":")):
            if tail.lstrip("-#: ").strip():
                return True
        elif tail:
            return True
        # Check standalone comment immediately above (skipping other directives).
        prev = lineno - 2
        while prev >= 0:
            prev_line = lines[prev].strip()
            if not prev_line.startswith("#"):
                return False
            if PY_DIRECTIVE_ONLY_RE.match(prev_line):
                prev -= 1
                continue
            return bool(prev_line.lstrip("#").strip())
        return False
    return True


def check_python_suppression_reasons(rel: str, text: str) -> list[Violation]:
    if not rel.endswith(".py") or "/_proto/" in rel:
        return []
    lines = text.splitlines()
    violations: list[Violation] = []
    try:
        tokens = list(tokenize.generate_tokens(io.StringIO(text).readline))
    except (tokenize.TokenError, IndentationError):
        return []
    for tok in tokens:
        if tok.type != tokenize.COMMENT:
            continue
        comment = tok.string.strip()
        if not (PY_NOQA_RE.match(comment) or PY_TYPE_IGNORE_RE.match(comment)):
            continue
        if not _py_has_reason(comment, lines, tok.start[0]):
            violations.append(
                Violation(
                    rel,
                    tok.start[0],
                    "require-suppression-reason",
                    "suppression requires a reason: add `-- <reason>` or a comment on the line above",
                )
            )
    return violations


def _extract_js_comments(text: str) -> list[tuple[int, int, int, str]]:
    """Returns (start_line, end_line, start_col, inner_text) for JS/TS comments."""
    comments: list[tuple[int, int, int, str]] = []
    i = 0
    n = len(text)
    line = 1
    col = 0
    in_str: str | None = None
    while i < n:
        ch = text[i]
        if in_str is not None:
            if ch == "\\" and i + 1 < n:
                if text[i + 1] == "\n":
                    line += 1
                    col = 0
                else:
                    col += 2
                i += 2
                continue
            if ch == in_str:
                in_str = None
            if ch == "\n":
                line += 1
                col = 0
            else:
                col += 1
            i += 1
            continue
        if ch in ("'", '"', "`"):
            in_str = ch
            i += 1
            col += 1
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "/":
            start_line, start_col = line, col
            i += 2
            col += 2
            buf_start = i
            while i < n and text[i] != "\n":
                i += 1
                col += 1
            comments.append((start_line, start_line, start_col, text[buf_start:i]))
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "*":
            start_line, start_col = line, col
            i += 2
            col += 2
            buf_start = i
            while i + 1 < n and not (text[i] == "*" and text[i + 1] == "/"):
                if text[i] == "\n":
                    line += 1
                    col = 0
                else:
                    col += 1
                i += 1
            end_line = line
            inner = text[buf_start:i]
            if i + 1 < n:
                i += 2
                col += 2
            comments.append((start_line, end_line, start_col, inner))
            continue
        if ch == "\n":
            line += 1
            col = 0
        else:
            col += 1
        i += 1
    return comments


def check_js_suppression_reasons(rel: str, text: str) -> list[Violation]:
    if not rel.endswith((".ts", ".tsx", ".js", ".mjs", ".cjs")) or rel.endswith(".d.ts"):
        return []
    lines = text.splitlines()
    comments = _extract_js_comments(text)
    own_line_by_end: dict[int, tuple[int, str]] = {}
    for start_line, end_line, start_col, inner in comments:
        prefix = lines[start_line - 1][:start_col] if start_line - 1 < len(lines) else ""
        if prefix.strip() == "":
            own_line_by_end[end_line] = (start_line, inner)

    def explained_above(start_line: int) -> bool:
        probe = start_line - 1
        while probe in own_line_by_end:
            prev_start, prev_inner = own_line_by_end[probe]
            if JS_DIRECTIVE_ONLY_RE.match(prev_inner) or not prev_inner.strip(" *\t\r\n"):
                probe = prev_start - 1
                continue
            return True
        return False

    violations: list[Violation] = []
    for start_line, _end_line, _col, inner in comments:
        m_dis = JS_DISABLE_RE.match(inner)
        if m_dis:
            rest = m_dis.group(1)
            has_inline = "--" in rest and bool(rest.split("--", 1)[1].strip(" *\t\r\n"))
            if not has_inline and not explained_above(start_line):
                violations.append(
                    Violation(
                        rel,
                        start_line,
                        "require-suppression-reason",
                        "lint disable directive requires `-- <reason>` or an explanatory comment on the line above",
                    )
                )
            continue
        m_ts = JS_TS_DIRECTIVE_RE.match(inner)
        if m_ts:
            tail = m_ts.group(1).lstrip(" \t:-*").strip(" *\t\r\n")
            if not tail and not explained_above(start_line):
                violations.append(
                    Violation(
                        rel,
                        start_line,
                        "require-suppression-reason",
                        "TypeScript suppression directive requires a reason after the directive or on the line above",
                    )
                )
    return violations


def _dataclass_decorator_info(class_node: ast.ClassDef) -> tuple[bool, bool]:
    """Returns (is_dataclass, has_kw_only_true)."""
    for dec in class_node.decorator_list:
        if isinstance(dec, ast.Name) and dec.id == "dataclass":
            return True, False
        if isinstance(dec, ast.Attribute) and dec.attr == "dataclass":
            return True, False
        if isinstance(dec, ast.Call):
            fn = dec.func
            is_dc = (isinstance(fn, ast.Name) and fn.id == "dataclass") or (
                isinstance(fn, ast.Attribute) and fn.attr == "dataclass"
            )
            if is_dc:
                for kw in dec.keywords:
                    if (
                        kw.arg == "kw_only"
                        and isinstance(kw.value, ast.Constant)
                        and kw.value.value is True
                    ):
                        return True, True
                return True, False
    return False, False


def _positional_dataclass_fields(class_node: ast.ClassDef) -> list[str]:
    fields: list[str] = []
    for stmt in class_node.body:
        if not isinstance(stmt, ast.AnnAssign) or not isinstance(stmt.target, ast.Name):
            continue
        ann = stmt.annotation
        # Stop at `_: KW_ONLY` sentinel.
        if (isinstance(ann, ast.Name) and ann.id == "KW_ONLY") or (
            isinstance(ann, ast.Attribute) and ann.attr == "KW_ONLY"
        ):
            break
        # Skip ClassVar fields.
        if isinstance(ann, ast.Subscript) and (
            (isinstance(ann.value, ast.Name) and ann.value.id == "ClassVar")
            or (isinstance(ann.value, ast.Attribute) and ann.value.attr == "ClassVar")
        ):
            continue
        # Skip `field(..., kw_only=True)`.
        if isinstance(stmt.value, ast.Call):
            is_kw_only_field = any(
                kw.arg == "kw_only"
                and isinstance(kw.value, ast.Constant)
                and kw.value.value is True
                for kw in stmt.value.keywords
            )
            if is_kw_only_field:
                continue
        fields.append(stmt.target.id)
    return fields


def check_python_dataclasses(
    rel: str, text: str, legacy_map: dict[str, list[str]]
) -> tuple[list[Violation], set[str]]:
    if not rel.startswith("sdk/python/falsim/") or "/_proto/" in rel:
        return [], set()
    try:
        tree = ast.parse(text, filename=rel)
    except SyntaxError:
        return [], set()

    violations: list[Violation] = []
    seen_legacy: set[str] = set()
    for node in tree.body:
        if not isinstance(node, ast.ClassDef) or node.name.startswith("_"):
            continue
        is_dc, kw_only = _dataclass_decorator_info(node)
        if not is_dc or kw_only:
            continue
        key = f"{rel}:{node.name}"
        if key not in legacy_map:
            violations.append(
                Violation(
                    rel,
                    node.lineno,
                    "python-dataclass-kw-only",
                    f"public dataclass {node.name} must use @dataclass(kw_only=True) to prevent positional field shifts",
                )
            )
            continue
        seen_legacy.add(key)
        expected_prefix = legacy_map[key]
        actual = _positional_dataclass_fields(node)
        if actual[: len(expected_prefix)] != expected_prefix:
            violations.append(
                Violation(
                    rel,
                    node.lineno,
                    "python-dataclass-kw-only",
                    f"legacy positional dataclass {node.name} shifted or removed frozen fields "
                    f"(expected prefix {expected_prefix!r}, got {actual[:len(expected_prefix)]!r}); "
                    "append new fields at the end or mark them kw_only=True",
                )
            )
    return violations, seen_legacy


def walk_repo(root: Path = ROOT) -> Iterable[Path]:
    for path in sorted(root.rglob("*")):
        rel_parts = path.relative_to(root).parts
        if any(part in SKIP_DIRS for part in rel_parts):
            continue
        if path.is_file():
            yield path


def run_checks(
    paths: Sequence[Path] | None = None,
    *,
    root: Path = ROOT,
    allowlist_path: Path = ALLOWLIST_PATH,
) -> list[Violation]:
    full_tree = paths is None or len(paths) == 0
    targets = list(walk_repo(root)) if full_tree else [Path(p) for p in paths]
    allowlist = load_allowlist(allowlist_path)
    ts_allow = set(allowlist.get("ts-filename-case", []))
    emb_allow = set(allowlist.get("no-embedded-source", []))
    dc_legacy: dict[str, list[str]] = allowlist.get("legacy_positional_dataclasses", {})

    violations: list[Violation] = []
    used_ts_allow: set[str] = set()
    used_emb_allow: set[str] = set()
    used_dc_legacy: set[str] = set()

    for path in targets:
        if not path.is_file():
            continue
        rel = rel_posix(path, root)
        suffix = path.suffix

        if suffix in (".ts", ".tsx"):
            ts_v = check_ts_filename(rel, set())
            if ts_v:
                if rel in ts_allow:
                    used_ts_allow.add(rel)
                else:
                    violations.extend(ts_v)

        if suffix in (".py", ".sh", ".nix", ".ts", ".tsx", ".js", ".mjs", ".cjs", ".rs"):
            text = path.read_text(encoding="utf-8", errors="replace")
        else:
            continue

        if suffix in (".sh", ".nix"):
            emb_v = check_embedded_source_script(rel, text, set())
            if emb_v:
                if rel in emb_allow:
                    used_emb_allow.add(rel)
                else:
                    violations.extend(emb_v)
        elif suffix == ".py":
            emb_v = check_embedded_source_python(rel, text, set())
            if emb_v:
                if rel in emb_allow:
                    used_emb_allow.add(rel)
                else:
                    violations.extend(emb_v)
            violations.extend(check_python_fspath(rel, text))
            violations.extend(check_python_suppression_reasons(rel, text))
            dc_v, seen_dc = check_python_dataclasses(rel, text, dc_legacy)
            violations.extend(dc_v)
            used_dc_legacy.update(seen_dc)
        elif suffix in (".ts", ".tsx", ".js", ".mjs", ".cjs"):
            violations.extend(check_js_suppression_reasons(rel, text))
        elif suffix == ".rs":
            violations.extend(check_rust_cluster_grpc_fs(rel, text))

    # Ratchet check on full-tree runs: stale allowlist entries must be removed.
    if full_tree:
        allow_rel = rel_posix(allowlist_path, root)
        for stale in sorted(ts_allow - used_ts_allow):
            violations.append(
                Violation(
                    allow_rel,
                    1,
                    "stale-allowlist",
                    f"remove stale ts-filename-case allowlist entry {stale!r}",
                )
            )
        for stale in sorted(emb_allow - used_emb_allow):
            violations.append(
                Violation(
                    allow_rel,
                    1,
                    "stale-allowlist",
                    f"remove stale no-embedded-source allowlist entry {stale!r}",
                )
            )
        for stale in sorted(set(dc_legacy.keys()) - used_dc_legacy):
            violations.append(
                Violation(
                    allow_rel,
                    1,
                    "stale-allowlist",
                    f"remove stale legacy_positional_dataclasses entry {stale!r}",
                )
            )

    return violations


def main(argv: Sequence[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument(
        "paths", nargs="*", help="files to check; checks the whole tree when omitted"
    )
    args = ap.parse_args(argv)
    paths = [Path(p) for p in args.paths] if args.paths else None
    violations = run_checks(paths)
    if violations:
        for v in violations:
            print(v.format())
        print(f"\n{len(violations)} rule violation(s)", file=sys.stderr)
        return 1
    scope = f"{len(paths)} file(s)" if paths else "repository"
    print(f"check-rules: {scope} checked, no violations")
    return 0


if __name__ == "__main__":
    sys.exit(main())
