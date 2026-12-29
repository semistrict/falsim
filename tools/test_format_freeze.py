#!/usr/bin/env python3
"""Unit tests for tools/format-freeze.py."""

from __future__ import annotations

import importlib.util
import sys
import unittest
from pathlib import Path

TOOLS_DIR = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location("format_freeze", TOOLS_DIR / "format-freeze.py")
assert SPEC is not None and SPEC.loader is not None
format_freeze = importlib.util.module_from_spec(SPEC)
sys.modules["format_freeze"] = format_freeze
SPEC.loader.exec_module(format_freeze)


class FormatFreezeTests(unittest.TestCase):
    def test_corpus_append_only_allows_additions_and_rejects_edits_or_deletes(self) -> None:
        base = {
            "crates/falsim-core/tests/formats/manifest-6.json": "aaa",
            "crates/falsim-core/tests/formats/trace-2.bin": "bbb",
        }
        added_ok = {
            **base,
            "crates/falsim-core/tests/formats/manifest-8.json": "ccc",
        }
        self.assertEqual(format_freeze.check_corpus_diff(base, added_ok), [])

        modified_bad = {
            "crates/falsim-core/tests/formats/manifest-6.json": "zzz",
        }
        issues = format_freeze.check_corpus_diff(base, modified_bad)
        self.assertEqual(len(issues), 2)
        self.assertTrue(any("modified" in i for i in issues))
        self.assertTrue(any("deleted" in i for i in issues))

    def test_version_constants_allow_bumping_current_and_reject_lowering_or_raising_oldest(
        self,
    ) -> None:
        base_files = {
            "crates/falsim-trace/src/manifest.rs": (
                "pub const MANIFEST_VERSION: u32 = 7;\n"
                "pub const OLDEST_MANIFEST_VERSION: u32 = 6;\n"
            ),
            "crates/falsim-trace/src/lib.rs": "pub const TRACE_VERSION: u32 = 2;\n",
        }
        good_head = {
            "crates/falsim-trace/src/manifest.rs": (
                "pub const MANIFEST_VERSION: u32 = 8;\n"
                "pub const OLDEST_MANIFEST_VERSION: u32 = 6;\n"
            ),
            "crates/falsim-trace/src/lib.rs": "pub const TRACE_VERSION: u32 = 2;\n",
        }
        self.assertEqual(
            format_freeze.check_version_constants(base_files.get, good_head.get), []
        )

        bad_head = {
            "crates/falsim-trace/src/manifest.rs": (
                "pub const MANIFEST_VERSION: u32 = 6;\n"
                "pub const OLDEST_MANIFEST_VERSION: u32 = 7;\n"
            ),
            "crates/falsim-trace/src/lib.rs": "// removed\n",
        }
        issues = format_freeze.check_version_constants(base_files.get, bad_head.get)
        self.assertEqual(len(issues), 3)
        self.assertTrue(any("version-lowered" in i for i in issues))
        self.assertTrue(any("oldest-raised" in i for i in issues))
        self.assertTrue(any("constant-removed" in i for i in issues))

    def test_trailer_pattern_matches_breaks_format(self) -> None:
        self.assertIsNotNone(
            format_freeze.TRAILER_RE.search("Summary\n\nBreaks-format: agreed v8 cutover\n")
        )
        self.assertIsNone(format_freeze.TRAILER_RE.search("No trailer here\n"))


if __name__ == "__main__":
    unittest.main()
