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
    def test_flags_ignoring_existing_test_but_allows_new_should_panic_test(self) -> None:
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

        new_panic_test = "\n".join(
            [
                "diff --git a/crates/falsim-core/tests/foo.rs b/crates/falsim-core/tests/foo.rs",
                "--- a/crates/falsim-core/tests/foo.rs",
                "+++ b/crates/falsim-core/tests/foo.rs",
                "@@ -10,0 +11,4 @@",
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

    def test_flags_removing_checked_suffix_from_prose_linter(self) -> None:
        drop_ts = "\n".join(
            [
                "diff --git a/tools/check-prose.py b/tools/check-prose.py",
                "--- a/tools/check-prose.py",
                "+++ b/tools/check-prose.py",
                "@@ -35,1 +35,0 @@",
                '-    ".ts",',
            ]
        )
        flags = test_weakening.analyze_diff(drop_ts)
        self.assertEqual([f.rule for f in flags], ["scope-reduced"])


if __name__ == "__main__":
    unittest.main()
