#!/usr/bin/env python3
"""Run fast affected local checks for this branch's changes.

Reuses the `dorny/paths-filter` graph from `.github/workflows/ci.yml` so local
pre-push verification stays aligned with CI path filters without duplicating
pattern lists.

    python3 tools/check-changed.py               # compare against merge-base with origin/main
    python3 tools/check-changed.py <ref>         # compare against merge-base with <ref>
    python3 tools/check-changed.py --compact     # print only failing/timed-out excerpts (~40 lines) + summary
    python3 tools/check-changed.py --dry-run     # print planned steps and CI filter matches without running
"""

from __future__ import annotations

import argparse
import fnmatch
import os
import re
import shutil
import signal
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Sequence

ROOT = Path(__file__).resolve().parent.parent
CI_WORKFLOW_PATH = ROOT / ".github" / "workflows" / "ci.yml"

ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;]*m")
PRIMARY_DIAG_RE = re.compile(
    r"(?:^|\s)(?:error\[E\d+\]:|FAIL\b|FAILED\b|×\s|✕\s|✗\s|error\s+TS\d+:|"
    r"thread '[^']+' panicked|rule violation|violation\(s\))"
)
FALLBACK_DIAG_RE = re.compile(
    r"(?:^|\s)(?:error:|Error:|AssertionError|SyntaxError|TypeError|ValueError|"
    r"NameError|Traceback \(most recent call last\)|ERR_[A-Z0-9_]+)"
)

# Suffixes checked by tools/check-prose.py (keep binary/data files out of targeted calls).
PROSE_CHECKED_SUFFIXES = {
    ".md",
    ".py",
    ".sh",
    ".nix",
    ".yml",
    ".rs",
    ".c",
    ".h",
    ".toml",
    ".html",
    ".css",
    ".txt",
    ".ts",
    ".tsx",
}

# Fast zero-KVM Python SDK unit test modules run locally when python_sdk changes.
FAST_PYTHON_SDK_TESTS = [
    "sdk/python/tests/test_surface_parity.py",
    "sdk/python/tests/test_cluster_paths.py",
    "sdk/python/tests/test_disk_and_trigger_faults.py",
    "sdk/python/tests/test_hotbed_backend.py",
    "sdk/python/tests/test_cov.py",
    "sdk/python/tests/test_guest.py",
]


@dataclass(frozen=True)
class Step:
    name: str
    cmd: tuple[str, ...]
    cwd: Path = ROOT
    env_extra: tuple[tuple[str, str], ...] = ()


@dataclass(frozen=True)
class StepResult:
    name: str
    outcome: str  # "pass" | "FAIL" | "TIMEOUT" | "skip"
    elapsed_s: float
    output: str


def compact_step_output(output: str, max_lines: int = 40) -> str:
    """Extracts ~40 lines centered around the first primary diagnostic line."""
    raw = output.rstrip().splitlines()
    first = 0
    while first < len(raw) and not raw[first].strip():
        first += 1
    lines = raw[first:]
    if len(lines) <= max_lines:
        return "\n".join(lines)

    first_diag = -1
    for idx, raw_line in enumerate(lines):
        plain = ANSI_ESCAPE_RE.sub("", raw_line) if "\x1b[" in raw_line else raw_line
        if PRIMARY_DIAG_RE.search(plain):
            first_diag = idx
            break
        if first_diag < 0 and FALLBACK_DIAG_RE.search(plain):
            first_diag = idx

    if first_diag >= 0:
        start = min(max(0, first_diag - 2), max(0, len(lines) - max_lines))
        end = min(len(lines), start + max_lines)
        out: list[str] = []
        if start > 0:
            out.append(f"... ({start} earlier lines omitted)")
        out.extend(lines[start:end])
        if end < len(lines):
            out.append(
                f"... ({len(lines) - end} more lines omitted; rerun without --compact for full output)"
            )
        return "\n".join(out)

    head = max_lines // 2
    tail = max_lines - head
    return "\n".join(
        [
            *lines[:head],
            f"... ({len(lines) - max_lines} lines omitted; rerun without --compact for full output)",
            *lines[len(lines) - tail :],
        ]
    )


def parse_ci_path_filters(workflow_path: Path = CI_WORKFLOW_PATH) -> dict[str, list[str]]:
    """Reads the `dorny/paths-filter` `filters: |` block directly from ci.yml."""
    lines = workflow_path.read_text(encoding="utf-8").splitlines()
    filters: dict[str, list[str]] = {}
    in_filters = False
    filters_indent = 0
    current_group: str | None = None

    for line in lines:
        if not in_filters:
            m = re.match(r"^(\s*)filters:\s*\|\s*$", line)
            if m:
                in_filters = True
                filters_indent = len(m.group(1))
            continue

        if not line.strip():
            continue
        indent = len(line) - len(line.lstrip(" "))
        if indent <= filters_indent:
            break

        group_m = re.match(r"^\s+([a-zA-Z0-9_-]+):\s*$", line)
        if group_m:
            current_group = group_m.group(1)
            filters[current_group] = []
            continue

        item_m = re.match(r"^\s+-\s*['\"]?([^'\"]+)['\"]?\s*$", line)
        if item_m and current_group is not None:
            filters[current_group].append(item_m.group(1).strip())

    return filters


def match_glob_pattern(rel_path: str, pattern: str) -> bool:
    """Matches a POSIX repo-relative path against a dorny/paths-filter glob."""
    # Handle `prefix/**` (matches anything under prefix/).
    if pattern.endswith("/**"):
        prefix = pattern[:-3].rstrip("/")
        return rel_path.startswith(prefix + "/")
    if "**" in pattern:
        regex = "^" + re.escape(pattern).replace(r"\*\*", ".*").replace(r"\*", "[^/]*") + "$"
        return bool(re.match(regex, rel_path))
    return fnmatch.fnmatchcase(rel_path, pattern)


def evaluate_filters(
    changed_files: Sequence[str], filters: dict[str, list[str]]
) -> dict[str, bool]:
    matched: dict[str, bool] = {}
    for group, patterns in filters.items():
        matched[group] = any(
            match_glob_pattern(path, pat) for path in changed_files for pat in patterns
        )
    return matched


def _git(args: Sequence[str], cwd: Path = ROOT) -> str:
    proc = subprocess.run(
        ["git", "-c", "core.quotePath=false", *args],
        cwd=cwd,
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"git {' '.join(args)} failed: {proc.stderr.strip()}")
    return proc.stdout


def resolve_comparison_base(explicit_ref: str | None, root: Path = ROOT) -> tuple[str, str]:
    candidates: list[tuple[str, str]]
    if explicit_ref:
        candidates = [(explicit_ref, explicit_ref)]
    else:
        remotes = [r for r in _git(["remote"], cwd=root).splitlines() if r.strip()]
        candidates = [(f"{r}/main", f"refs/remotes/{r}/main") for r in remotes]
        if not candidates:
            candidates = [("main", "main")]

    best: tuple[int, str, str] | None = None
    for ref_label, rev in candidates:
        proc = subprocess.run(
            ["git", "merge-base", "HEAD", rev],
            cwd=root,
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            continue
        base = proc.stdout.strip()
        if not base:
            continue
        ahead = int(_git(["rev-list", "--count", f"{base}..HEAD"], cwd=root).strip())
        if best is None or ahead < best[0]:
            best = (ahead, ref_label, base)
        if ahead == 0:
            break

    if best is None:
        tried = ", ".join(label for label, _ in candidates)
        raise RuntimeError(f"no merge-base found with {tried}; run git fetch or pass a ref")
    return best[1], best[2]


def collect_changed_files(base: str, root: Path = ROOT) -> list[str]:
    diff_out = _git(["diff", "--name-only", "--no-renames", "-z", base, "--"], cwd=root)
    untracked_out = _git(["ls-files", "--others", "--exclude-standard", "-z"], cwd=root)
    files = {p for p in diff_out.split("\0") + untracked_out.split("\0") if p}
    return sorted(files)


def _python_pytest_command(test_files: Sequence[str]) -> tuple[tuple[str, ...], tuple[tuple[str, str], ...]]:
    uv = shutil.which("uv")
    if uv:
        return (
            (
                uv,
                "run",
                "--quiet",
                "--with",
                "grpclib",
                "--with",
                "protobuf",
                "--with",
                "pytest",
                "python3",
                "-m",
                "pytest",
                "-v",
                *test_files,
            ),
            (("PYTHONPATH", "sdk/python"),),
        )
    return (
        (sys.executable, "-m", "pytest", "-v", *test_files),
        (("PYTHONPATH", "sdk/python"),),
    )


def plan_steps(
    changed_files: Sequence[str],
    base: str,
    matched_filters: dict[str, bool],
    root: Path = ROOT,
) -> tuple[list[Step], list[str]]:
    present = [f for f in changed_files if (root / f).is_file()]
    steps: list[Step] = []

    # 1. Always run prose + rules checks (filtering prose targets to text suffixes).
    prose_targets = [f for f in present if Path(f).suffix in PROSE_CHECKED_SUFFIXES]
    if "tools/check-prose.py" in changed_files:
        steps.append(Step("prose (full)", (sys.executable, "tools/check-prose.py")))
    elif prose_targets:
        steps.append(Step("prose", (sys.executable, "tools/check-prose.py", *prose_targets)))

    full_rules_triggers = {"tools/check-rules.py", "tools/check-rules-allowlist.json"}
    if full_rules_triggers.intersection(changed_files):
        steps.append(
            Step("rules (full)", (sys.executable, "tools/check-rules.py", "--base", base))
        )
    elif present:
        steps.append(
            Step(
                "rules",
                (sys.executable, "tools/check-rules.py", "--base", base, *present),
            )
        )

    if any(
        f.startswith("crates/falsim-core/tests/formats/") or f.endswith(".rs")
        for f in changed_files
    ) and (root / "tools" / "format-freeze.py").is_file():
        steps.append(
            Step(
                "format-freeze",
                (sys.executable, "tools/format-freeze.py", "--base", base, "--worktree"),
            )
        )

    # 2. Tool & guardrail self-tests when their files change.
    tool_tests: list[tuple[set[str], Step]] = [
        (
            {"tools/check-rules.py", "tools/test_check_rules.py", "tools/check-rules-allowlist.json"},
            Step("test_check_rules", (sys.executable, "-m", "unittest", "-v", "tools/test_check_rules.py")),
        ),
        (
            {"tools/check-changed.py", "tools/test_check_changed.py", ".github/workflows/ci.yml"},
            Step("test_check_changed", (sys.executable, "-m", "unittest", "-v", "tools/test_check_changed.py")),
        ),
        (
            {"tools/ci/probe_kvm.py", "tools/ci/test_probe_kvm.py", ".github/workflows/ci.yml"},
            Step("test_probe_kvm", (sys.executable, "-m", "unittest", "-v", "tools/ci/test_probe_kvm.py")),
        ),
        (
            {"tools/format-freeze.py", "tools/test_format_freeze.py"},
            Step("test_format_freeze", (sys.executable, "-m", "unittest", "-v", "tools/test_format_freeze.py")),
        ),
        (
            {"tools/test-weakening.py", "tools/test_test_weakening.py"},
            Step("test_test_weakening", (sys.executable, "-m", "unittest", "-v", "tools/test_test_weakening.py")),
        ),
        (
            {"tools/package-npm.mjs", "tools/package-npm.test.mjs"},
            Step("package-npm.test", ("node", "--test", "tools/package-npm.test.mjs")),
        ),
        (
            {"tools/setup-worktree.mjs", "tools/setup-worktree.test.mjs", "t3.json"},
            Step("setup-worktree.test", ("node", "--test", "tools/setup-worktree.test.mjs")),
        ),
        (
            {".github/scripts/test-delta.cjs", ".github/scripts/test-delta.test.cjs", ".github/workflows/pr-size.yml"},
            Step("test-delta.test", ("node", "--test", ".github/scripts/test-delta.test.cjs")),
        ),
    ]
    for triggers, step in tool_tests:
        if triggers.intersection(changed_files):
            test_target = step.cmd[-1]
            if (root / test_target).is_file():
                steps.append(step)

    if matched_filters.get("release_tools"):
        steps.append(
            Step(
                "release-tools",
                (sys.executable, "-m", "unittest", "-v", "tools/test_publish_release.py"),
            )
        )

    # 3. Rust fast checks (workspace clippy + lib/bin unit tests; falsim-init clippy if touched).
    if matched_filters.get("rust"):
        steps.append(
            Step(
                "cargo clippy",
                (
                    "cargo",
                    "clippy",
                    "--locked",
                    "--workspace",
                    "--lib",
                    "--bins",
                    "--tests",
                    "--examples",
                    "--",
                    "-D",
                    "warnings",
                ),
            )
        )
        steps.append(
            Step(
                "cargo test (unit)",
                ("cargo", "test", "--locked", "--workspace", "--lib", "--bins"),
            )
        )
        if any(f.startswith("crates/falsim-init/") for f in changed_files):
            steps.append(
                Step(
                    "falsim-init clippy",
                    ("cargo", "clippy", "--locked", "--all-targets", "--", "-D", "warnings"),
                    cwd=root / "crates" / "falsim-init",
                )
            )

    # 4. Python SDK fast zero-KVM unit tests.
    if matched_filters.get("python_sdk"):
        existing_py_tests = [t for t in FAST_PYTHON_SDK_TESTS if (root / t).is_file()]
        if existing_py_tests:
            cmd, env_extra = _python_pytest_command(existing_py_tests)
            steps.append(Step("python-sdk (unit)", cmd, env_extra=env_extra))

    # 5. Web UI + npm launcher checks.
    skipped_notes: list[str] = []
    if matched_filters.get("web_ui"):
        ui_dir = root / "ui"
        if (ui_dir / "node_modules").is_dir() or (root / "node_modules").is_dir():
            # Fresh worktrees do not have the gitignored TanStack routeTree.gen.ts
            # until Vite build generates it (mirroring CI's web-ui job).
            if not (ui_dir / "src" / "routeTree.gen.ts").is_file():
                steps.append(Step("ui build", ("pnpm", "--dir", "ui", "build")))
            steps.append(Step("ui typecheck", ("pnpm", "--dir", "ui", "typecheck")))
            steps.append(Step("ui test", ("pnpm", "--dir", "ui", "test")))
        else:
            skipped_notes.append(
                "ui checks skipped: node_modules not installed (run `node tools/setup-worktree.mjs`)"
            )
        if any(f.startswith("npm/") for f in changed_files) and (
            root / "npm" / "falsim" / "bin" / "falsim.test.js"
        ).is_file():
            steps.append(Step("npm launcher test", ("node", "--test", "npm/falsim/bin/falsim.test.js")))

    # Summarize heavier CI jobs that still run remotely.
    ci_also: list[str] = []
    if matched_filters.get("rust"):
        ci_also.extend([
            "lint-and-test-arm64", "build-musl-arm64", "vm-tests-core",
            "vm-tests-cluster", "nested-kvm", "nested-kvm-stock-linux",
        ])
    if matched_filters.get("rust") or matched_filters.get("python_sdk") or matched_filters.get("go_sdk"):
        ci_also.extend(["vm-tests-sdk", "build-guest-arm64", "vm-tests-arm64"])
    if matched_filters.get("python_sdk"):
        ci_also.append("python-sdk-arm64")
    if matched_filters.get("web_ui"):
        ci_also.append("web-ui-arm64")
    return steps, ci_also, skipped_notes


def run_step(step: Step, timeout_seconds: int) -> StepResult:
    env = os.environ.copy()
    for k, v in step.env_extra:
        env[k] = v
    started = time.monotonic()
    proc = subprocess.Popen(
        step.cmd,
        cwd=step.cwd,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        start_new_session=True,
    )
    try:
        output, _ = proc.communicate(timeout=timeout_seconds)
        elapsed = time.monotonic() - started
        outcome = "pass" if proc.returncode == 0 else "FAIL"
        return StepResult(step.name, outcome, elapsed, output or "")
    except subprocess.TimeoutExpired:
        try:
            os.killpg(proc.pid, signal.SIGTERM)
        except OSError:
            proc.kill()
        try:
            output, _ = proc.communicate(timeout=5)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except OSError:
                proc.kill()
            output, _ = proc.communicate()
        elapsed = time.monotonic() - started
        return StepResult(step.name, "TIMEOUT", elapsed, output or "")


def main(argv: Sequence[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("ref", nargs="?", default=None, help="base git ref (defaults to closest remote main)")
    ap.add_argument(
        "--compact",
        action="store_true",
        help="only print failing/timed-out step excerpts (~40 lines) plus summary",
    )
    ap.add_argument(
        "--timeout",
        type=int,
        default=600,
        help="per-step timeout in seconds (default: 600)",
    )
    ap.add_argument(
        "--dry-run",
        action="store_true",
        help="print matched CI filters and planned steps without running them",
    )
    args = ap.parse_args(argv)
    if args.timeout < 1:
        print("check-changed: --timeout must be a positive integer", file=sys.stderr)
        return 2

    try:
        ref_label, base = resolve_comparison_base(args.ref)
        changed_files = collect_changed_files(base)
    except RuntimeError as exc:
        print(f"check-changed: {exc}", file=sys.stderr)
        return 2

    if not changed_files:
        print(f"check-changed: no changes since {base[:12]} ({ref_label}).")
        return 0

    filters = parse_ci_path_filters()
    matched = evaluate_filters(changed_files, filters)
    steps, ci_also, skipped_notes = plan_steps(changed_files, base, matched)

    active_filters = [k for k, v in matched.items() if v]
    print(
        f"check-changed: {len(changed_files)} file(s) since {base[:12]} ({ref_label}); "
        f"filters: {', '.join(active_filters) or 'none'}"
    )

    if args.dry_run:
        for step in steps:
            print(f"  would run [{step.name}]: {' '.join(step.cmd)}")
        for note in skipped_notes:
            print(f"  {note}")
        if ci_also:
            print(f"  CI also runs: {', '.join(ci_also)}")
        return 0

    results: list[StepResult] = []
    for step in steps:
        res = run_step(step, args.timeout)
        results.append(res)
        if not args.compact or res.outcome != "pass":
            timing = (
                f"killed after {args.timeout}s"
                if res.outcome == "TIMEOUT"
                else f"{res.elapsed_s:.1f}s"
            )
            print(f"\n> {res.name}  {res.outcome}  {timing}")
            body = res.output.rstrip()
            if body:
                print(compact_step_output(body) if args.compact else body)

    print("\ncheck-changed summary")
    for res in results:
        timing = (
            f"killed after {args.timeout}s"
            if res.outcome == "TIMEOUT"
            else f"{res.elapsed_s:.1f}s"
        )
        print(f"  {res.outcome:7s}  {res.name}  {timing}")
    for note in skipped_notes:
        print(f"  {note}")
    if ci_also:
        print(f"  CI also runs: {', '.join(ci_also)}")

    return 0 if all(r.outcome == "pass" for r in results) else 1


if __name__ == "__main__":
    sys.exit(main())
