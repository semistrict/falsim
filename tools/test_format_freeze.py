#!/usr/bin/env python3
"""Unit tests for tools/format-freeze.py."""

from __future__ import annotations

import importlib.util
import sys
import tempfile
import unittest
from pathlib import Path

TOOLS_DIR = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location("format_freeze", TOOLS_DIR / "format-freeze.py")
assert SPEC is not None and SPEC.loader is not None
format_freeze = importlib.util.module_from_spec(SPEC)
sys.modules["format_freeze"] = format_freeze
SPEC.loader.exec_module(format_freeze)


class FormatFreezeTests(unittest.TestCase):
    def test_all_tracked_constants_parse_on_live_repository(self) -> None:
        all_consts = (
            format_freeze.MONOTONIC_CURRENT_CONSTS + format_freeze.MONOTONIC_OLDEST_CONSTS
        )
        for rel_path, const_name in all_consts:
            src = format_freeze.read_worktree_file(rel_path)
            self.assertIsNotNone(src, f"missing tracked file {rel_path}")
            val = format_freeze.parse_const_u32(src, const_name)
            self.assertIsNotNone(
                val, f"failed to parse {const_name} in {rel_path}"
            )
            self.assertGreater(val, 0)

        # Lowering coverage.rs VERSION (while leaving byte offset HDR_VERSION intact) must fail.
        cov_path = "crates/falsim-vmm/src/coverage.rs"
        cov_src = format_freeze.read_worktree_file(cov_path)
        assert cov_src is not None
        cov_lowered = cov_src.replace("pub const VERSION: u32 = 3;", "pub const VERSION: u32 = 2;", 1)
        self.assertNotEqual(cov_src, cov_lowered)
        cov_issues = format_freeze.check_version_constants(
            lambda p: cov_src if p == cov_path else None,
            lambda p: cov_lowered if p == cov_path else None,
        )
        self.assertEqual(len(cov_issues), 1)
        self.assertIn("VERSION: version-lowered (3 -> 2)", cov_issues[0])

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

    def test_version_constants_cover_private_snapshot_and_keyframe_versions(self) -> None:
        base_files = {
            "crates/falsim-trace/src/manifest.rs": (
                "pub const MANIFEST_VERSION: u32 = 7;\n"
                "pub const OLDEST_MANIFEST_VERSION: u32 = 6;\n"
            ),
            "crates/falsim-core/src/cluster.rs": "const CKF_VERSION: u32 = 16;\n",
            "crates/falsim-core/src/cluster_session.rs": "const SAVED_SNAP_VERSION: u32 = 16;\n",
            "crates/falsim-trace/src/lib.rs": "pub const TRACE_VERSION: u32 = 2;\n",
        }
        good_head = {
            **base_files,
            "crates/falsim-trace/src/manifest.rs": (
                "pub const MANIFEST_VERSION: u32 = 8;\n"
                "pub const OLDEST_MANIFEST_VERSION: u32 = 6;\n"
            ),
            "crates/falsim-core/src/cluster.rs": "const CKF_VERSION: u32 = 17;\n",
        }
        self.assertEqual(
            format_freeze.check_version_constants(base_files.get, good_head.get), []
        )

        bad_head = {
            "crates/falsim-trace/src/manifest.rs": (
                "pub const MANIFEST_VERSION: u32 = 6;\n"
                "pub const OLDEST_MANIFEST_VERSION: u32 = 7;\n"
            ),
            "crates/falsim-core/src/cluster.rs": "const CKF_VERSION: u32 = 15;\n",
            "crates/falsim-core/src/cluster_session.rs": "const SAVED_SNAP_VERSION: u32 = 15;\n",
            "crates/falsim-trace/src/lib.rs": "// removed\n",
        }
        issues = format_freeze.check_version_constants(base_files.get, bad_head.get)
        self.assertEqual(len(issues), 5)
        self.assertTrue(any("CKF_VERSION: version-lowered" in i for i in issues))
        self.assertTrue(any("SAVED_SNAP_VERSION: version-lowered" in i for i in issues))
        self.assertTrue(any("oldest-raised" in i for i in issues))
        self.assertTrue(any("constant-removed" in i for i in issues))

    def test_worktree_corpus_hash_detects_uncommitted_edits(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sample = root / "crates" / "falsim-core" / "tests" / "formats" / "trace-2.bin"
            sample.parent.mkdir(parents=True)
            sample.write_bytes(b"original-bytes")
            before = format_freeze.list_worktree_corpus_blobs(root=root)

            sample.write_bytes(b"edited-bytes")
            after = format_freeze.list_worktree_corpus_blobs(root=root)
            issues = format_freeze.check_corpus_diff(before, after)
            self.assertEqual(len(issues), 1)
            self.assertIn("modified", issues[0])

    def test_trailer_requires_nonblank_reason_on_same_line(self) -> None:
        self.assertIsNotNone(
            format_freeze.TRAILER_RE.search("Summary\n\nBreaks-format: agreed v8 cutover\n")
        )
        self.assertIsNone(format_freeze.TRAILER_RE.search("No trailer here\n"))
        # Empty trailer followed by a newline and heading must NOT match.
        self.assertIsNone(format_freeze.TRAILER_RE.search("Breaks-format:\n\n# Heading\n"))
        self.assertIsNone(format_freeze.TRAILER_RE.search("Breaks-format:   \nNext line\n"))


if __name__ == "__main__":
    unittest.main()
