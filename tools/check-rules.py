#!/usr/bin/env python3
"""Mechanical convention checks for Falsim.

Enforces repository conventions that otherwise slip through review:

1. ts-filename-case: .ts/.tsx modules use lowerCamelCase filenames (with a
   frozen legacy allowlist ratchet and exemptions for configs, declarations,
   generated files, TanStack file routes, and example scripts).
2. no-embedded-source: bans inline multi-line scripts in Python string literals
   and interpreter heredocs in shell/Nix scripts (pinned per-file occurrence
   counts in the frozen allowlist).
3. no-raw-host-fs-path: enforces centralized host path resolution
   (`resolve_path` in crates/falsim-core/src/cluster_grpc.rs and `_host_path`
   in sdk/python/falsim/).
4. require-suppression-reason: requires a justification comment on Python
   (`# noqa`, `# type: ignore`) and TS/JS (`@ts-expect-error`, `@ts-ignore`,
   `@ts-nocheck`, `eslint-disable`, `oxlint-disable`) suppressions.
5. python-dataclass-kw-only: requires keyword-only constructors for new public
   dataclasses in sdk/python/falsim/ and locks effective positional __init__
   parameter prefixes for legacy backwards-compatible dataclasses.

    python3 tools/check-rules.py                     # whole tree + ratchet
    python3 tools/check-rules.py --base origin/main  # also reject allowlist growth
    python3 tools/check-rules.py path1 path2         # targeted files
"""

from __future__ import annotations

import argparse
import ast
import io
import json
import os
import re
import subprocess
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
    ".venv",
    "venv",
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

# Command-position interpreter followed by a heredoc (`<<` / `<<-`, NOT `<<<`
# here-string), allowing leading `VAR=val` assignments or `env`.
INTERPRETER_HEREDOC_RE = re.compile(
    r"(?:^|[;&|()])\s*(?:[A-Za-z_][A-Za-z0-9_]*=\S+\s+)*(?:env\s+(?:[A-Za-z_][A-Za-z0-9_]*=\S+\s+)*)?"
    r"(?:python3?|node|sh|bash|zsh|perl|ruby|awk)\b[^\n]*(?<!<)<<(?!<)-?\s*['\"]?[A-Za-z_][A-Za-z0-9_]*['\"]?"
)
SHEBANG_RE = re.compile(r"(?m)^#!\s*/")
PY_CODE_SIG_RE = re.compile(
    r"(?m)(?:^\s*(?:import |from \w+ import |def \w+\(|class \w+[:(]|"
    r"function \w+\(|export (?:default |const |function )|const \w+\s*=|"
    r"set -[euo]|package main\b|fn main\s*\(|CREATE TABLE\b|"
    r"SELECT .+ FROM\b|<!DOCTYPE html|<html\b))"
)

PY_NOQA_RE = re.compile(
    r"^#\s*noqa(?:\s*:\s*[A-Za-z0-9_]+(?:\s*,\s*[A-Za-z0-9_]+)*)?(.*)$",
    re.IGNORECASE,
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

RUST_FS_START_RE = re.compile(r"\b(?:std::)?fs::(?:[A-Za-z_][A-Za-z0-9_]*::)*([a-z_][A-Za-z0-9_]*)\s*\(")
RUST_RAW_PATH_ARG_RE = re.compile(
    r"\b(?:p|req|params)\.[a-z0-9_]*path\b|\bPathBuf::from\s*\(|\bPath::new\s*\("
)
RUST_IDENT_ARG_RE = re.compile(r"^\s*&?\s*(?:mut\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*$")
RUST_LET_BIND_RE = re.compile(
    r"\blet\s+(?:mut\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*(?::[^=]+)?=\s*([^;]+);"
)
RUST_IF_LET_PARENT_RE = re.compile(
    r"\bif\s+let\s+Some\(\s*([A-Za-z_][A-Za-z0-9_]*)\s*\)\s*=\s*([A-Za-z_][A-Za-z0-9_]*)\.parent\s*\("
)
RUST_ARM_BOUNDARY_RE = re.compile(
    r"^\s*(?:WorkerOp::[A-Za-z0-9_]+\s*\(|(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?fn\s+[A-Za-z0-9_]+\s*\()"
)

# Narrow helper functions in sdk/python/falsim/ allowed to call os.fspath().
ALLOWED_FSPATH_FUNCS = {"_host_path", "_context_relative_path"}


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


def load_allowlist_from_git(
    base_ref: str, allowlist_rel: str, root: Path = ROOT
) -> tuple[dict | None, str | None]:
    """Returns `(allowlist_or_none, error_message_or_none)`.

    Verifies `base_ref` resolves to a valid commit first so a typo or shallow
    checkout failure never silently disables the anti-growth ratchet.
    """
    verify = subprocess.run(
        ["git", "rev-parse", "--verify", f"{base_ref}^{{commit}}"],
        cwd=root,
        capture_output=True,
        text=True,
        check=False,
    )
    if verify.returncode != 0:
        err = verify.stderr.strip() or f"invalid git ref {base_ref!r}"
        return None, f"cannot resolve --base {base_ref!r}: {err}"

    exists = subprocess.run(
        ["git", "cat-file", "-e", f"{base_ref}:{allowlist_rel}"],
        cwd=root,
        capture_output=True,
        text=True,
        check=False,
    )
    if exists.returncode != 0:
        # Valid base commit, allowlist file did not exist yet (initial PR).
        return None, None

    proc = subprocess.run(
        ["git", "show", f"{base_ref}:{allowlist_rel}"],
        cwd=root,
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        err = proc.stderr.strip() or "git show failed"
        return None, f"cannot read {base_ref}:{allowlist_rel}: {err}"
    try:
        return json.loads(proc.stdout), None
    except json.JSONDecodeError as exc:
        return None, f"invalid JSON in {base_ref}:{allowlist_rel}: {exc}"


def check_allowlist_growth(
    base_allowlist: dict, current_allowlist: dict, allow_rel: str
) -> list[Violation]:
    """Ensures tools/check-rules-allowlist.json is shrink-only relative to base."""
    violations: list[Violation] = []

    base_ts = set(base_allowlist.get("ts-filename-case", []))
    curr_ts = set(current_allowlist.get("ts-filename-case", []))
    for added in sorted(curr_ts - base_ts):
        violations.append(
            Violation(
                allow_rel,
                1,
                "allowlist-growth",
                f"ts-filename-case allowlist is frozen; cannot add {added!r}",
            )
        )

    base_emb_raw = base_allowlist.get("no-embedded-source", {})
    curr_emb_raw = current_allowlist.get("no-embedded-source", {})
    base_emb = (
        {k: int(v) for k, v in base_emb_raw.items()}
        if isinstance(base_emb_raw, dict)
        else {k: 1 for k in base_emb_raw}
    )
    curr_emb = (
        {k: int(v) for k, v in curr_emb_raw.items()}
        if isinstance(curr_emb_raw, dict)
        else {k: 1 for k in curr_emb_raw}
    )
    for path_key, count in sorted(curr_emb.items()):
        base_count = base_emb.get(path_key, 0)
        if count > base_count:
            violations.append(
                Violation(
                    allow_rel,
                    1,
                    "allowlist-growth",
                    f"no-embedded-source allowlist is frozen; cannot increase {path_key!r} "
                    f"from {base_count} to {count}",
                )
            )

    base_dc: dict[str, list[str]] = base_allowlist.get("legacy_positional_dataclasses", {})
    curr_dc: dict[str, list[str]] = current_allowlist.get("legacy_positional_dataclasses", {})
    for cls_key, fields in sorted(curr_dc.items()):
        if cls_key not in base_dc:
            violations.append(
                Violation(
                    allow_rel,
                    1,
                    "allowlist-growth",
                    f"legacy_positional_dataclasses is frozen; cannot add {cls_key!r} "
                    "(use @dataclass(kw_only=True) instead)",
                )
            )
        elif fields != base_dc[cls_key]:
            violations.append(
                Violation(
                    allow_rel,
                    1,
                    "allowlist-growth",
                    f"legacy_positional_dataclasses prefix for {cls_key!r} is frozen and cannot be modified",
                )
            )
    return violations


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


def check_embedded_source_script(rel: str, text: str) -> list[Violation]:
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


def check_embedded_source_python(rel: str, text: str) -> list[Violation]:
    if rel in ("tools/check-rules.py", "tools/test_check_rules.py"):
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
            if len(lines) < 2:
                continue
            has_shebang = bool(SHEBANG_RE.search(node.value))
            has_multi_code = len(lines) >= 3 and len(PY_CODE_SIG_RE.findall(node.value)) >= 2
            if has_shebang or has_multi_code:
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

    def visit(node: ast.AST, in_allowed: bool) -> None:
        next_in_allowed = in_allowed or (
            isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
            and node.name in ALLOWED_FSPATH_FUNCS
        )
        if isinstance(node, ast.Call) and not next_in_allowed:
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
            visit(child, next_in_allowed)

    visit(tree, False)
    return violations


def _strip_rust_comments_keep_lines(text: str) -> str:
    """Strips `//` and `/* */` comments from Rust source while preserving newlines."""
    out: list[str] = []
    i = 0
    n = len(text)
    in_str = False
    while i < n:
        ch = text[i]
        if in_str:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if ch == '"':
                in_str = False
            i += 1
            continue
        if ch == '"':
            in_str = True
            out.append(ch)
            i += 1
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "/":
            while i < n and text[i] != "\n":
                out.append(" ")
                i += 1
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "*":
            depth = 1
            out.append("  ")
            i += 2
            while i < n and depth > 0:
                if text[i] == "/" and i + 1 < n and text[i + 1] == "*":
                    depth += 1
                    out.append("  ")
                    i += 2
                elif text[i] == "*" and i + 1 < n and text[i + 1] == "/":
                    depth -= 1
                    out.append("  ")
                    i += 2
                else:
                    out.append("\n" if text[i] == "\n" else " ")
                    i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _extract_balanced_call_args(text: str, open_paren_idx: int) -> str:
    depth = 1
    i = open_paren_idx + 1
    n = len(text)
    in_str = False
    while i < n and depth > 0:
        ch = text[i]
        if in_str:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == '"':
                in_str = False
            i += 1
            continue
        if ch == '"':
            in_str = True
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return text[open_paren_idx + 1 : i]
        i += 1
    return text[open_paren_idx + 1 :]


def _first_call_arg(args: str) -> str:
    depth = 0
    in_str = False
    i = 0
    while i < len(args):
        ch = args[i]
        if in_str:
            if ch == "\\" and i + 1 < len(args):
                i += 2
                continue
            if ch == '"':
                in_str = False
            i += 1
            continue
        if ch == '"':
            in_str = True
        elif ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        elif ch == "," and depth == 0:
            return args[:i].strip()
        i += 1
    return args.strip()


def _is_expr_resolved(expr: str, resolved_vars: set[str]) -> bool:
    expr = expr.strip()
    if "resolve_path(" in expr:
        return True
    m_ident = RUST_IDENT_ARG_RE.match(expr)
    if m_ident:
        return m_ident.group(1) in resolved_vars
    # Allow `resolved.parent()`, `resolved.join(...)`, `&resolved` variants.
    m_method = re.match(r"^&?\s*([A-Za-z_][A-Za-z0-9_]*)\.(?:parent|join|as_path|to_path_buf)\s*\(", expr)
    if m_method:
        return m_method.group(1) in resolved_vars
    return False


def _mark_cfg_test_lines(clean_lines: list[str]) -> list[bool]:
    """Marks lines inside `#[cfg(...test...)]`-annotated Rust items (whether a
    single test helper `fn`, `struct`, or an entire `mod tests { ... }`)."""
    in_test = [False] * len(clean_lines)
    i = 0
    n = len(clean_lines)
    while i < n:
        stripped = clean_lines[i].strip()
        if re.match(r"^#\[cfg\((?:test|all\(test\b|any\([^)]*\btest\b)", stripped):
            in_test[i] = True
            # Advance past any stacked attributes on the same item.
            j = i + 1
            while j < n and (not clean_lines[j].strip() or clean_lines[j].strip().startswith("#[")):
                in_test[j] = True
                j += 1
            depth = 0
            seen_brace = False
            while j < n:
                in_test[j] = True
                opens = clean_lines[j].count("{")
                closes = clean_lines[j].count("}")
                if opens > 0:
                    seen_brace = True
                depth += opens - closes
                if seen_brace and depth <= 0:
                    j += 1
                    break
                if not seen_brace and clean_lines[j].rstrip().endswith(";"):
                    j += 1
                    break
                j += 1
            i = j
            continue
        i += 1
    return in_test


def check_rust_cluster_grpc_fs(rel: str, text: str) -> list[Violation]:
    if rel != "crates/falsim-core/src/cluster_grpc.rs":
        return []
    raw_lines = text.splitlines()
    start_idx = 0
    for idx, line in enumerate(raw_lines):
        if line.startswith("fn build_explore_plan(") or line.startswith("fn handle_worker_op("):
            start_idx = idx
            break

    section_lines = raw_lines[start_idx:]
    section_text = "\n".join(section_lines)
    clean_text = _strip_rust_comments_keep_lines(section_text)
    clean_lines = clean_text.splitlines()
    cfg_test_mask = _mark_cfg_test_lines(clean_lines)

    # Precompute line offsets in clean_text for mapping match positions -> line numbers.
    line_starts: list[int] = []
    pos = 0
    for ln in clean_lines:
        line_starts.append(pos)
        pos += len(ln) + 1

    def offset_to_rel_line(offset: int) -> int:
        lo, hi = 0, len(line_starts) - 1
        while lo <= hi:
            mid = (lo + hi) // 2
            if line_starts[mid] <= offset:
                lo = mid + 1
            else:
                hi = mid - 1
        return max(0, hi)

    # Track per-arm / per-function resolved path bindings line by line.
    resolved_vars_at_line: list[set[str]] = []
    current_vars: set[str] = set()
    for rel_i, cline in enumerate(clean_lines):
        if cfg_test_mask[rel_i]:
            resolved_vars_at_line.append(set())
            continue
        if RUST_ARM_BOUNDARY_RE.match(cline):
            current_vars = set()
        for m in RUST_LET_BIND_RE.finditer(cline):
            var_name, rhs = m.group(1), m.group(2)
            if "resolve_path(" in rhs or any(
                re.search(rf"\b{re.escape(rv)}\b", rhs) for rv in current_vars
            ):
                current_vars.add(var_name)
            else:
                current_vars.discard(var_name)
        for m in RUST_IF_LET_PARENT_RE.finditer(cline):
            parent_var, base_var = m.group(1), m.group(2)
            if base_var in current_vars:
                current_vars.add(parent_var)
        resolved_vars_at_line.append(set(current_vars))

    violations: list[Violation] = []
    for match in RUST_FS_START_RE.finditer(clean_text):
        rel_line = offset_to_rel_line(match.start())
        if cfg_test_mask[rel_line]:
            continue
        abs_line = start_idx + rel_line + 1
        window = raw_lines[max(start_idx, abs_line - 3) : abs_line]
        if any("host-path-ok:" in w for w in window):
            continue
        open_paren = match.end() - 1
        full_args = _extract_balanced_call_args(clean_text, open_paren)
        first_arg = _first_call_arg(full_args)
        resolved_vars = resolved_vars_at_line[rel_line]
        if _is_expr_resolved(first_arg, resolved_vars):
            continue
        if RUST_RAW_PATH_ARG_RE.search(first_arg):
            violations.append(
                Violation(
                    rel,
                    abs_line,
                    "no-raw-host-fs-path",
                    "std::fs call passes raw request/unnormalized path; resolve through resolve_path() first",
                )
            )
        else:
            violations.append(
                Violation(
                    rel,
                    abs_line,
                    "no-raw-host-fs-path",
                    f"std::fs call path argument `{first_arg}` is not bound from resolve_path() "
                    "(or annotate with `// host-path-ok: <reason>`)",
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


def _dataclass_decorator_info(class_node: ast.ClassDef) -> tuple[bool, bool, bool]:
    """Returns (is_dataclass, class_default_kw_only, class_init)."""
    for dec in class_node.decorator_list:
        if isinstance(dec, ast.Name) and dec.id == "dataclass":
            return True, False, True
        if isinstance(dec, ast.Attribute) and dec.attr == "dataclass":
            return True, False, True
        if isinstance(dec, ast.Call):
            fn = dec.func
            is_dc = (isinstance(fn, ast.Name) and fn.id == "dataclass") or (
                isinstance(fn, ast.Attribute) and fn.attr == "dataclass"
            )
            if is_dc:
                kw_only = False
                init = True
                for kw in dec.keywords:
                    if (
                        kw.arg == "kw_only"
                        and isinstance(kw.value, ast.Constant)
                        and isinstance(kw.value.value, bool)
                    ):
                        kw_only = kw.value.value
                    elif (
                        kw.arg == "init"
                        and isinstance(kw.value, ast.Constant)
                        and isinstance(kw.value.value, bool)
                    ):
                        init = kw.value.value
                return True, kw_only, init
    return False, False, True


def _is_field_call(expr: ast.expr | None) -> bool:
    if not isinstance(expr, ast.Call):
        return False
    fn = expr.func
    return (isinstance(fn, ast.Name) and fn.id == "field") or (
        isinstance(fn, ast.Attribute) and fn.attr == "field"
    )


def _effective_positional_init_params(
    class_node: ast.ClassDef, class_kw_only: bool
) -> list[str]:
    """Computes the exact ordered positional `__init__` parameters for a
    `@dataclass`, accounting for class-level `kw_only`, `KW_ONLY` sentinels,
    `ClassVar`, `field(init=False)`, and per-field `field(kw_only=...)`."""
    default_kw_only = class_kw_only
    positional: list[str] = []
    for stmt in class_node.body:
        if not isinstance(stmt, ast.AnnAssign) or not isinstance(stmt.target, ast.Name):
            continue
        ann = stmt.annotation
        if (isinstance(ann, ast.Name) and ann.id == "KW_ONLY") or (
            isinstance(ann, ast.Attribute) and ann.attr == "KW_ONLY"
        ):
            default_kw_only = True
            continue
        if isinstance(ann, ast.Subscript) and (
            (isinstance(ann.value, ast.Name) and ann.value.id == "ClassVar")
            or (isinstance(ann.value, ast.Attribute) and ann.value.attr == "ClassVar")
        ):
            continue
        field_init = True
        field_kw_only: bool | None = None
        if _is_field_call(stmt.value):
            assert isinstance(stmt.value, ast.Call)
            for kw in stmt.value.keywords:
                if kw.arg == "init" and isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, bool):
                    field_init = kw.value.value
                elif kw.arg == "kw_only" and isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, bool):
                    field_kw_only = kw.value.value
        if not field_init:
            continue
        effective_kw_only = default_kw_only if field_kw_only is None else field_kw_only
        if not effective_kw_only:
            positional.append(stmt.target.id)
    return positional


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
        is_dc, class_kw_only, class_init = _dataclass_decorator_info(node)
        if not is_dc:
            continue
        key = f"{rel}:{node.name}"
        has_custom_init = any(
            isinstance(stmt, ast.FunctionDef) and stmt.name == "__init__"
            for stmt in node.body
        )
        has_bases = bool(node.bases)

        if key in legacy_map:
            seen_legacy.add(key)
            if has_bases or has_custom_init or not class_init:
                violations.append(
                    Violation(
                        rel,
                        node.lineno,
                        "python-dataclass-kw-only",
                        f"legacy positional dataclass {node.name} cannot use inheritance, "
                        "custom __init__, or init=False without breaking positional constructor compatibility",
                    )
                )
                continue
            actual_pos = _effective_positional_init_params(node, class_kw_only)
            expected_prefix = legacy_map[key]
            if actual_pos[: len(expected_prefix)] != expected_prefix:
                violations.append(
                    Violation(
                        rel,
                        node.lineno,
                        "python-dataclass-kw-only",
                        f"legacy positional dataclass {node.name} shifted or removed frozen __init__ fields "
                        f"(expected prefix {expected_prefix!r}, got {actual_pos[:len(expected_prefix)]!r}); "
                        "append new fields at the end or mark them kw_only=True",
                    )
                )
            continue

        if has_custom_init or not class_init or has_bases:
            violations.append(
                Violation(
                    rel,
                    node.lineno,
                    "python-dataclass-kw-only",
                    f"public dataclass {node.name} must be a standalone @dataclass(kw_only=True) "
                    "without inheritance, init=False, or custom __init__",
                )
            )
            continue
        actual_pos = _effective_positional_init_params(node, class_kw_only)
        if actual_pos:
            violations.append(
                Violation(
                    rel,
                    node.lineno,
                    "python-dataclass-kw-only",
                    f"public dataclass {node.name} exposes positional __init__ parameter(s) "
                    f"{actual_pos!r}; use @dataclass(kw_only=True) without kw_only=False overrides",
                )
            )
    return violations, seen_legacy


def walk_repo(root: Path = ROOT) -> Iterable[Path]:
    collected: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        base = Path(dirpath)
        for name in sorted(filenames):
            collected.append(base / name)
    collected.sort()
    yield from collected


def run_checks(
    paths: Sequence[Path] | None = None,
    *,
    root: Path = ROOT,
    allowlist_path: Path = ALLOWLIST_PATH,
    base_ref: str | None = None,
) -> list[Violation]:
    full_tree = paths is None or len(paths) == 0
    targets = list(walk_repo(root)) if full_tree else [Path(p) for p in paths]
    allowlist = load_allowlist(allowlist_path)
    ts_allow = set(allowlist.get("ts-filename-case", []))
    raw_emb_allow = allowlist.get("no-embedded-source", {})
    emb_allow: dict[str, int] = (
        {k: int(v) for k, v in raw_emb_allow.items()}
        if isinstance(raw_emb_allow, dict)
        else {k: 1 for k in raw_emb_allow}
    )
    dc_legacy: dict[str, list[str]] = allowlist.get("legacy_positional_dataclasses", {})

    violations: list[Violation] = []
    allow_rel = rel_posix(allowlist_path, root)

    if base_ref:
        base_allow, base_err = load_allowlist_from_git(base_ref, allow_rel, root=root)
        if base_err is not None:
            violations.append(Violation(allow_rel, 1, "invalid-base", base_err))
        elif base_allow is not None:
            violations.extend(check_allowlist_growth(base_allow, allowlist, allow_rel))

    used_ts_allow: set[str] = set()
    emb_counts: dict[str, int] = {}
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
            emb_v = check_embedded_source_script(rel, text)
            if emb_v:
                emb_counts[rel] = emb_counts.get(rel, 0) + len(emb_v)
                allowed_count = emb_allow.get(rel, 0)
                if len(emb_v) > allowed_count:
                    violations.extend(emb_v[allowed_count:])
        elif suffix == ".py":
            emb_v = check_embedded_source_python(rel, text)
            if emb_v:
                emb_counts[rel] = emb_counts.get(rel, 0) + len(emb_v)
                allowed_count = emb_allow.get(rel, 0)
                if len(emb_v) > allowed_count:
                    violations.extend(emb_v[allowed_count:])
            violations.extend(check_python_fspath(rel, text))
            violations.extend(check_python_suppression_reasons(rel, text))
            dc_v, seen_dc = check_python_dataclasses(rel, text, dc_legacy)
            violations.extend(dc_v)
            used_dc_legacy.update(seen_dc)
        elif suffix in (".ts", ".tsx", ".js", ".mjs", ".cjs"):
            violations.extend(check_js_suppression_reasons(rel, text))
        elif suffix == ".rs":
            violations.extend(check_rust_cluster_grpc_fs(rel, text))

    # Ratchet check on full-tree runs: stale or over-provisioned allowlist entries must shrink.
    if full_tree:
        for stale in sorted(ts_allow - used_ts_allow):
            violations.append(
                Violation(
                    allow_rel,
                    1,
                    "stale-allowlist",
                    f"remove stale ts-filename-case allowlist entry {stale!r}",
                )
            )
        for path_key, allowed_count in sorted(emb_allow.items()):
            observed = emb_counts.get(path_key, 0)
            if observed < allowed_count:
                violations.append(
                    Violation(
                        allow_rel,
                        1,
                        "stale-allowlist",
                        f"shrink no-embedded-source allowlist entry {path_key!r} from {allowed_count} to {observed}",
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
        "--base",
        default=None,
        help="git ref whose tools/check-rules-allowlist.json is the upper bound (rejects allowlist growth)",
    )
    ap.add_argument(
        "paths", nargs="*", help="files to check; checks the whole tree when omitted"
    )
    args = ap.parse_args(argv)
    paths = [Path(p) for p in args.paths] if args.paths else None
    violations = run_checks(paths, base_ref=args.base)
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
