#!/usr/bin/env python3
"""Unit tests for tools/check-changed.py."""

from __future__ import annotations

import importlib.util
import sys
import unittest
from pathlib import Path

TOOLS_DIR = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location("check_changed", TOOLS_DIR / "check-changed.py")
assert SPEC is not None and SPEC.loader is not None
check_changed = importlib.util.module_from_spec(SPEC)
sys.modules["check_changed"] = check_changed
SPEC.loader.exec_module(check_changed)


class CheckChangedTests(unittest.TestCase):
    def test_parses_ci_yml_path_filters(self) -> None:
        filters = check_changed.parse_ci_path_filters()
        self.assertIn("rust", filters)
        self.assertIn("python_sdk", filters)
        self.assertIn("web_ui", filters)
        self.assertIn("release_tools", filters)
        self.assertIn("crates/**", filters["rust"])
        self.assertIn("sdk/python/**", filters["python_sdk"])

    def test_evaluate_filters_matches_exact_and_recursive_globs(self) -> None:
        filters = check_changed.parse_ci_path_filters()
        docs_only = check_changed.evaluate_filters(["docs/internals/surface-parity.md"], filters)
        self.assertFalse(any(docs_only.values()))

        rust_change = check_changed.evaluate_filters(["crates/falsim-core/src/compose.rs"], filters)
        self.assertTrue(rust_change["rust"])
        self.assertFalse(rust_change["python_sdk"])
        self.assertFalse(rust_change["web_ui"])

        proto_change = check_changed.evaluate_filters(
            ["proto/falsim/cluster/v1/cluster.proto"], filters
        )
        self.assertTrue(proto_change["rust"])
        self.assertTrue(proto_change["python_sdk"])

        ui_change = check_changed.evaluate_filters(["ui/src/lib/handoff.ts"], filters)
        self.assertTrue(ui_change["web_ui"])
        self.assertFalse(ui_change["rust"])

    def test_arm64_checks_follow_the_linux_filters(self) -> None:
        filters = check_changed.parse_ci_path_filters()
        vm = {"build-guest-arm64", "vm-tests-arm64"}
        rust = vm | {"lint-and-test-arm64", "build-musl-arm64"}
        for path, expected in [
            ("crates/falsim-swcount/src/lib.rs", rust),
            ("guest/linux/config-arm64", rust),
            ("tools/ci/build-guest.sh", rust),
            ("sdk/python/falsim/node.py", vm | {"python-sdk-arm64"}),
            ("sdk/go/guest.go", vm),
            ("ui/src/index.ts", {"web-ui-arm64"}),
            ("README.md", set()),
        ]:
            with self.subTest(path=path):
                matched = check_changed.evaluate_filters([path], filters)
                _, jobs, _ = check_changed.plan_steps([path], "HEAD", matched)
                self.assertEqual({job for job in jobs if job.endswith("-arm64")}, expected)

    def test_plan_steps_for_docs_only_skips_heavy_checks(self) -> None:
        filters = check_changed.parse_ci_path_filters()
        changed = ["docs/internals/surface-parity.md"]
        matched = check_changed.evaluate_filters(changed, filters)
        steps, ci_also, skipped_notes = check_changed.plan_steps(changed, "HEAD", matched)
        names = [s.name for s in steps]
        self.assertIn("prose", names)
        self.assertIn("rules", names)
        self.assertNotIn("cargo clippy", names)
        self.assertNotIn("python-sdk (unit)", names)
        self.assertEqual(ci_also, [])
        self.assertEqual(skipped_notes, [])

    def test_plan_steps_ui_builds_route_tree_or_surfaces_missing_install(self) -> None:
        import tempfile

        filters = check_changed.parse_ci_path_filters()
        changed = ["ui/src/lib/handoff.ts"]
        matched = check_changed.evaluate_filters(changed, filters)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "ui" / "src" / "lib").mkdir(parents=True)
            (root / "ui" / "src" / "lib" / "handoff.ts").write_text("export const x = 1;\n")

            # Without node_modules, an explicit skip note is returned.
            steps_no_nm, _, skips_no_nm = check_changed.plan_steps(changed, "HEAD", matched, root=root)
            self.assertNotIn("ui typecheck", [s.name for s in steps_no_nm])
            self.assertTrue(any("node_modules not installed" in n for n in skips_no_nm))

            # With node_modules but no routeTree.gen.ts, ui build runs before ui typecheck.
            (root / "ui" / "node_modules").mkdir()
            steps_fresh, _, skips_fresh = check_changed.plan_steps(changed, "HEAD", matched, root=root)
            names = [s.name for s in steps_fresh]
            self.assertEqual(skips_fresh, [])
            self.assertIn("ui build", names)
            self.assertLess(names.index("ui build"), names.index("ui typecheck"))

    def test_compact_step_output_extracts_window_around_primary_diagnostic(self) -> None:
        preamble = [f"compiling crate-{i} v0.1.0" for i in range(60)]
        diag = [
            "error[E0308]: mismatched types",
            "  --> crates/falsim-core/src/compose.rs:10:5",
            "   | expected u32, found String",
        ]
        tail = [f"trailing note {i}" for i in range(50)]
        full = "\n".join(preamble + diag + tail)

        compact = check_changed.compact_step_output(full, max_lines=40)
        lines = compact.splitlines()
        self.assertIn("... (58 earlier lines omitted)", lines[0])
        self.assertTrue(any("error[E0308]: mismatched types" in ln for ln in lines))
        self.assertIn("more lines omitted; rerun without --compact for full output", lines[-1])
        self.assertLessEqual(len(lines), 42)

    def test_compact_step_output_handles_ansi_and_fallback_head_tail(self) -> None:
        ansi_lines = [f"line {i}" for i in range(30)] + [
            "\x1b[31mFAIL\x1b[0m src/foo.test.ts",
            "expected 1 to equal 2",
        ] + [f"after {i}" for i in range(30)]
        compact = check_changed.compact_step_output("\n".join(ansi_lines), max_lines=10)
        self.assertIn("FAIL", compact)
        self.assertIn("earlier lines omitted", compact)

        no_diag = "\n".join(f"ordinary output {i}" for i in range(80))
        fallback = check_changed.compact_step_output(no_diag, max_lines=20)
        self.assertIn("ordinary output 0", fallback)
        self.assertIn("ordinary output 79", fallback)
        self.assertIn("60 lines omitted; rerun without --compact", fallback)


if __name__ == "__main__":
    unittest.main()
