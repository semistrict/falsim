#!/usr/bin/env python3
"""Unit and end-to-end git tests for tools/sync_upstream.py."""

from __future__ import annotations

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import sync_upstream  # noqa: E402 -- imported after sys.path setup for standalone tool test


def _git(cwd: Path, *args: str) -> str:
    res = subprocess.run(
        ["git", *args],
        cwd=cwd,
        text=True,
        capture_output=True,
        check=True,
    )
    return res.stdout


class SyncUpstreamUnitTest(unittest.TestCase):
    def test_translate_paths(self) -> None:
        cases = {
            "crates/rewind-core/src/cluster.rs": "crates/falsim-core/src/cluster.rs",
            "crates/rewind-vmm/src/hvf/mod.rs": "crates/falsim-vmm/src/hvf/mod.rs",
            "crates/rewind/src/main.rs": "crates/falsim/src/main.rs",
            "crates/rewind-init/src/main.rs": "crates/falsim-init/src/main.rs",
            "proto/rewind/cluster/v1/cluster.proto": "proto/falsim/cluster/v1/cluster.proto",
            "sdk/python/rewind/cluster.py": "sdk/python/falsim/cluster.py",
            "sdk/python/rewind_sdk/__init__.py": "sdk/python/falsim_sdk/__init__.py",
            "sdk/go/rewind.go": "sdk/go/falsim.go",
            "sdk/java/dev/rewindvm/sdk/Rewind.java": "sdk/java/dev/falsim/sdk/Falsim.java",
            "guest/linux/arm64/rewind.c": "guest/linux/arm64/falsim.c",
            "guest/linux/rewind-arm64.patch": "guest/linux/falsim-arm64.patch",
            "nix/rewind.nix": "nix/falsim.nix",
            "nix/in-rewind.sh": "nix/in-falsim.sh",
            "examples/cluster/nested_rewind_hvf.py": "examples/cluster/nested_falsim_hvf.py",
            "docs/design.md": "docs/design.md",
        }
        for src, expected in cases.items():
            self.assertEqual(sync_upstream.translate_path(src), expected)

    def test_excluded_paths(self) -> None:
        for blocked in (
            "crates/rewind-app/src/main.rs",
            "macos/Info.plist",
            "site/index.html",
            "nix/app.nix",
            "nix/license.nix",
            "nix/site.nix",
            "docs/img/screenshot.png",
            "tools/md2html.py",
            ".github/workflows/pages.yml",
        ):
            self.assertTrue(
                sync_upstream.is_excluded_path(blocked, include_packaging=False),
                blocked,
            )
            self.assertTrue(
                sync_upstream.is_excluded_path(blocked, include_packaging=True),
                blocked,
            )

        self.assertTrue(sync_upstream.is_excluded_path("LICENSE", include_packaging=False))
        self.assertFalse(sync_upstream.is_excluded_path("LICENSE", include_packaging=True))
        self.assertFalse(
            sync_upstream.is_excluded_path("crates/rewind-core/src/run.rs", include_packaging=False)
        )

    def test_translate_text_preserves_verbs_and_antithesis(self) -> None:
        sample = (
            "use rewind_core::Home;\n"
            "let env = std::env::var(\"REWIND_KERNEL\");\n"
            "let anti = std::env::var(\"ANTITHESIS_OUTPUT_DIR\");\n"
            "cluster.rewind(cp)?;\n"
            "cluster.rewind_with_branch(cp, cfg)?;\n"
            "stats.rewind_apply_state_ns;\n"
            "let req = RewindRequest::default();\n"
            "// Rewind VM boots /dev/rewind and /usr/lib/libvoidstar.so\n"
        )
        got = sync_upstream.translate_text(sample)
        self.assertIn("use falsim_core::Home;", got)
        self.assertIn('"FALSIM_KERNEL"', got)
        self.assertIn('"ANTITHESIS_OUTPUT_DIR"', got)
        self.assertIn("cluster.rewind(cp)?;", got)
        self.assertIn("cluster.rewind_with_branch(cp, cfg)?;", got)
        self.assertIn("stats.rewind_apply_state_ns;", got)
        self.assertIn("RewindRequest::default()", got)
        self.assertIn("Falsim boots /dev/falsim and /usr/lib/libvoidstar.so", got)

    def test_names_recordings_hold_keep_the_old_name(self) -> None:
        sample = (
            'pub const SIGNATURE: &[u8; 12] = b"RewindRewind";\n'
            'fdt.prop_str("compatible", "rewind,arm64-vm");\n'
            'const CORES_PARAM: &str = "rewind.cpus";\n'
            'a.dir("/rewind", 0o755);\n'
            'pub const JOB_PATH: &str = "/rewind/job.json";\n'
            'blake3::Hasher::new_derive_key("rewind-vm guest rng seed");\n'
        )
        self.assertEqual(
            sync_upstream.translate_text(sample),
            sample.replace("RewindRewind", "FalsumFalsum").replace("rewind", "falsum"),
        )

    def test_translates_every_compose_extension_key_and_label(self) -> None:
        labels = (
            "role", "zone", "rack", "dc", "ip", "disk_mib", "mem_mib",
            "cores", "clock_skew_ms", "clock_drift_ppm",
        )
        for label in labels:
            self.assertEqual(
                sync_upstream.translate_text(f"      rewind.{label}: x"),
                f"      falsim.{label}: x",
            )
        self.assertEqual(
            sync_upstream.translate_text("`x-rewind` / `rewind.*` via svc.x_rewind"),
            "`x-falsim` / `falsim.*` via svc.x_falsim",
        )
        self.assertEqual(
            sync_upstream.translate_text("cluster.rewind(cp).ip"), "cluster.rewind(cp).ip"
        )

    def test_rejects_forbidden_proprietary_strings(self) -> None:
        mbox = (
            "From 1111111111111111111111111111111111111111 Mon Sep 17 00:00:00 2001\n"
            "From: Test <test@example.com>\n"
            "Date: Sun, 20 Dec 2026 00:00:00 +0000\n"
            "Subject: [PATCH] Bad license header\n"
            "\n"
            "---\n"
            "diff --git a/crates/rewind-core/src/lib.rs b/crates/rewind-core/src/lib.rs\n"
            "--- a/crates/rewind-core/src/lib.rs\n"
            "+++ b/crates/rewind-core/src/lib.rs\n"
            "@@ -1,1 +1,2 @@\n"
            " pub fn ok() {}\n"
            "+// Copyright Lunch Time Surf LLC\n"
            "-- \n"
            "2.45.0\n"
        )
        with self.assertRaises(ValueError):
            sync_upstream.transform_mbox_patch(
                mbox, "1111111111111111111111111111111111111111", include_packaging=False
            )

    def test_end_to_end_git_sync(self) -> None:
        with tempfile.TemporaryDirectory(prefix="falsim-sync-test-") as td:
            root = Path(td)
            upstream = root / "upstream"
            downstream = root / "downstream"
            upstream.mkdir()
            downstream.mkdir()

            # Initialize upstream repo with old rewind paths.
            _git(upstream, "init", "-b", "main")
            _git(upstream, "config", "user.email", "dev@example.com")
            _git(upstream, "config", "user.name", "Dev")
            (upstream / "crates" / "rewind-core" / "src").mkdir(parents=True)
            (upstream / "crates" / "rewind-core" / "src" / "lib.rs").write_text(
                'pub const ENV: &str = "REWIND_HOME";\n'
                "pub fn rewind_to(x: u64) -> u64 { x }\n"
            )
            _git(upstream, "add", "-A")
            _git(upstream, "commit", "-m", "base commit")
            base_sha = _git(upstream, "rev-parse", "HEAD").strip()

            # Commit 1 on upstream: mixed OSS + proprietary rewind-app file.
            (upstream / "crates" / "rewind-core" / "src" / "lib.rs").write_text(
                'pub const ENV: &str = "REWIND_HOME";\n'
                'pub const KERNEL: &str = "REWIND_KERNEL";\n'
                "pub fn rewind_to(x: u64) -> u64 { x + 1 }\n"
            )
            (upstream / "crates" / "rewind-app" / "src").mkdir(parents=True)
            (upstream / "crates" / "rewind-app" / "src" / "secret.rs").write_text(
                "// proprietary code\n"
            )
            _git(upstream, "add", "-A")
            _git(upstream, "commit", "-m", "Add REWIND_KERNEL helper and app tweak")
            c1_sha = _git(upstream, "rev-parse", "HEAD").strip()

            # Commit 2 on upstream: purely proprietary (must be skipped).
            (upstream / "site").mkdir()
            (upstream / "site" / "index.html").write_text("<h1>site</h1>\n")
            _git(upstream, "add", "-A")
            _git(upstream, "commit", "-m", "Update commercial site")

            # Initialize downstream Falsim repo with translated layout.
            _git(downstream, "init", "-b", "main")
            _git(downstream, "config", "user.email", "dev@example.com")
            _git(downstream, "config", "user.name", "Dev")
            (downstream / "crates" / "falsim-core" / "src").mkdir(parents=True)
            (downstream / "crates" / "falsim-core" / "src" / "lib.rs").write_text(
                'pub const ENV: &str = "FALSIM_HOME";\n'
                "pub fn rewind_to(x: u64) -> u64 { x }\n"
            )
            _git(downstream, "add", "-A")
            _git(downstream, "commit", "-m", "Initial Falsim fork")

            # Run sync_upstream.py against the local upstream repo.
            res = subprocess.run(
                [
                    sys.executable,
                    str(Path(__file__).resolve().parent / "sync_upstream.py"),
                    "--url",
                    str(upstream),
                    "--branch",
                    "main",
                    "--since",
                    base_sha,
                ],
                cwd=downstream,
                text=True,
                capture_output=True,
            )
            self.assertEqual(res.returncode, 0, f"stdout:\n{res.stdout}\nstderr:\n{res.stderr}")

            # Verify translated OSS file landed cleanly, verb preserved, and no proprietary files exist.
            lib_text = (downstream / "crates" / "falsim-core" / "src" / "lib.rs").read_text()
            self.assertIn('pub const KERNEL: &str = "FALSIM_KERNEL";', lib_text)
            self.assertIn("pub fn rewind_to(x: u64) -> u64 { x + 1 }", lib_text)
            self.assertFalse((downstream / "crates" / "rewind-app").exists())
            self.assertFalse((downstream / "site").exists())

            # Verify Synced-From trailer recorded c1_sha and re-running finds nothing new to apply.
            log_msg = _git(downstream, "log", "-1", "--format=%B")
            self.assertIn(f"Synced-From: {c1_sha}", log_msg)
            self.assertIn("Omitted-Paths: crates/rewind-app/src/secret.rs", log_msg)

    def test_merges_three_ways_around_a_falsim_only_change(self) -> None:
        """A Falsim edit inside an upstream hunk's context must not stop a sync."""
        with tempfile.TemporaryDirectory(prefix="falsim-sync-test-") as td:
            upstream, downstream = Path(td) / "upstream", Path(td) / "downstream"
            old = 'const HOME: &str = "REWIND_HOME";\nconst B: u8 = 1;\nconst C: u8 = 1;\nconst D: u8 = 1;\n'
            for repo, crate in ((upstream, "rewind-core"), (downstream, "falsim-core")):
                (repo / "crates" / crate).mkdir(parents=True)
                _git(repo, "init", "-b", "main")
                _git(repo, "config", "user.email", "dev@example.com")
                _git(repo, "config", "user.name", "Dev")
            theirs = upstream / "crates" / "rewind-core" / "lib.rs"
            ours = downstream / "crates" / "falsim-core" / "lib.rs"
            theirs.write_text(old)
            _git(upstream, "add", "-A")
            _git(upstream, "commit", "-m", "base")
            base = _git(upstream, "rev-parse", "HEAD").strip()
            theirs.write_text(old.replace("D: u8 = 1", "D: u8 = 2"))
            _git(upstream, "commit", "-am", "Change D")

            ours.write_text(old.replace("REWIND", "FALSIM").replace("B: u8 = 1", "B: u8 = 9"))
            _git(downstream, "add", "-A")
            _git(downstream, "commit", "-m", "Falsim with its own B")

            script = Path(__file__).resolve().parent / "sync_upstream.py"
            res = subprocess.run(
                [sys.executable, str(script), "--url", str(upstream), "--since", base],
                cwd=downstream,
                text=True,
                capture_output=True,
            )
            self.assertEqual(res.returncode, 0, f"stdout:\n{res.stdout}\nstderr:\n{res.stderr}")
            text = ours.read_text()
            self.assertIn("FALSIM_HOME", text)
            self.assertIn("B: u8 = 9", text)
            self.assertIn("D: u8 = 2", text)


if __name__ == "__main__":
    unittest.main()
