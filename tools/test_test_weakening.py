#!/usr/bin/env python3
"""Unit tests for tools/test-weakening.py."""

from __future__ import annotations

import importlib.util
import sys
import unittest
from pathlib import Path

TOOLS_DIR = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location("test_weakening", TOOLS_DIR / "test-weakening.py")
assert SPEC is not None and SPEC.loader is not None
test_weakening = importlib.util.module_from_spec(SPEC)
sys.modules["test_weakening"] = test_weakening
SPEC.loader.exec_module(test_weakening)


class TestWeakeningTests(unittest.TestCase):
    def test_flags_ignoring_existing_rust_and_js_tests_while_allowing_new_should_panic(
        self,
    ) -> None:
        ignore_existing = "\n".join(
            [
                "diff --git a/crates/falsim-core/tests/foo.rs b/crates/falsim-core/tests/foo.rs",
                "--- a/crates/falsim-core/tests/foo.rs",
                "+++ b/crates/falsim-core/tests/foo.rs",
                "@@ -10,0 +11,1 @@",
                "+#[ignore]",
            ]
        )
        flags = test_weakening.analyze_diff(ignore_existing)
        self.assertEqual([f.rule for f in flags], ["test-ignored"])

        # Replacing `it("ok", f)` with `it.skip("ok", f)` must be caught even
        # when a new active test is added immediately adjacent to it!
        js_skip_with_adjacent_new = "\n".join(
            [
                "diff --git a/ui/src/server/local-only.test.ts b/ui/src/server/local-only.test.ts",
                "--- a/ui/src/server/local-only.test.ts",
                "+++ b/ui/src/server/local-only.test.ts",
                "@@ -10,1 +10,2 @@",
                '-it("ok", f);',
                '+it.skip("ok", f);',
                '+it("new", f2);',
            ]
        )
        js_rules = {f.rule for f in test_weakening.analyze_diff(js_skip_with_adjacent_new)}
        self.assertIn("test-ignored", js_rules)

        # Adding a brand-new skipped test that did not exist before is allowed.
        js_brand_new_skip = "\n".join(
            [
                "diff --git a/ui/src/server/local-only.test.ts b/ui/src/server/local-only.test.ts",
                "--- a/ui/src/server/local-only.test.ts",
                "+++ b/ui/src/server/local-only.test.ts",
                "@@ -10,0 +11,1 @@",
                '+it.skip("brand_new_todo", f);',
            ]
        )
        self.assertEqual(test_weakening.analyze_diff(js_brand_new_skip), [])

        new_panic_test = "\n".join(
            [
                "diff --git a/crates/falsim-core/tests/foo.rs b/crates/falsim-core/tests/foo.rs",
                "--- a/crates/falsim-core/tests/foo.rs",
                "+++ b/crates/falsim-core/tests/foo.rs",
                "@@ -10,0 +11,5 @@",
                "+#[test]",
                "+#[should_panic]",
                "+fn rejects_bad_input() {",
                "+    panic!();",
                "+}",
            ]
        )
        self.assertEqual(test_weakening.analyze_diff(new_panic_test), [])

    def test_flags_net_test_and_assertion_removals_while_ignoring_moved_lines(self) -> None:
        net_loss = "\n".join(
            [
                "diff --git a/sdk/python/tests/test_cov.py b/sdk/python/tests/test_cov.py",
                "--- a/sdk/python/tests/test_cov.py",
                "+++ b/sdk/python/tests/test_cov.py",
                "@@ -20,2 +20,0 @@",
                "-def test_important():",
                "-    self.assertEqual(1, 1)",
            ]
        )
        rules = {f.rule for f in test_weakening.analyze_diff(net_loss)}
        self.assertEqual(rules, {"test-removed", "assertion-removed"})

        moved = "\n".join(
            [
                "diff --git a/sdk/python/tests/test_cov.py b/sdk/python/tests/test_cov.py",
                "--- a/sdk/python/tests/test_cov.py",
                "+++ b/sdk/python/tests/test_cov.py",
                "@@ -20,2 +20,0 @@",
                "-def test_moved():",
                "-    self.assertEqual(1, 1)",
                "@@ -50,0 +48,2 @@",
                "+def test_moved():",
                "+    self.assertEqual(1, 1)",
            ]
        )
        self.assertEqual(test_weakening.analyze_diff(moved), [])

    def test_scope_checks_catch_skip_dirs_additions_and_suffix_drops_without_false_positives(
        self,
    ) -> None:
        diff_prose = "\n".join(
            [
                "diff --git a/tools/check-prose.py b/tools/check-prose.py",
                "--- a/tools/check-prose.py",
                "+++ b/tools/check-prose.py",
                "@@ -10,1 +10,1 @@",
                '-    ".ts",',
                '+    "crates",',
            ]
        )
        old_src = 'CHECKED_SUFFIXES = {".md", ".ts"}\nSKIP_DIRS = {".git", ".venv"}\n'
        # Adding "crates" to SKIP_DIRS and dropping ".ts" from CHECKED_SUFFIXES -> 2 flags.
        bad_new = 'CHECKED_SUFFIXES = {".md"}\nSKIP_DIRS = {".git", ".venv", "crates"}\n'
        flags = test_weakening.analyze_diff(
            diff_prose,
            old_file=lambda _p: old_src,
            new_file=lambda _p: bad_new,
        )
        self.assertEqual(len(flags), 2)
        self.assertTrue(all(f.rule == "scope-reduced" for f in flags))

        # Removing ".venv" from SKIP_DIRS expands coverage and must NOT be flagged.
        expanded_new = 'CHECKED_SUFFIXES = {".md", ".ts"}\nSKIP_DIRS = {".git"}\n'
        self.assertEqual(
            test_weakening.analyze_diff(
                diff_prose,
                old_file=lambda _p: old_src,
                new_file=lambda _p: expanded_new,
            ),
            [],
        )

        # Replacing CHECKED_SUFFIXES with set(), narrowed frozenset(...), or dynamic expression must fail.
        for weakened in (
            'CHECKED_SUFFIXES = set()\nSKIP_DIRS = {".git", ".venv"}\n',
            'CHECKED_SUFFIXES = frozenset({".md"})\nSKIP_DIRS = {".git", ".venv"}\n',
            'CHECKED_SUFFIXES = compute_suffixes()\nSKIP_DIRS = {".git", ".venv"}\n',
        ):
            w_flags = test_weakening.analyze_diff(
                diff_prose,
                old_file=lambda _p: old_src,
                new_file=lambda _p: weakened,
            )
            self.assertTrue(
                any(f.rule == "scope-reduced" for f in w_flags),
                f"expected scope-reduced for {weakened!r}, got {w_flags}",
            )

    def test_trailer_requires_nonblank_reason_on_same_line(self) -> None:
        self.assertIsNotNone(
            test_weakening.TRAILER_RE.search("Weakens-tests: replaced redundant smoke test\n")
        )
        self.assertIsNone(test_weakening.TRAILER_RE.search("Weakens-tests:\n\n# Heading\n"))
        self.assertIsNone(test_weakening.TRAILER_RE.search("Weakens-tests:   \nNext line\n"))


if __name__ == "__main__":
    unittest.main()
