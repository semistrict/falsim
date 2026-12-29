#!/usr/bin/env python3
"""Unit tests for tools/publish_release.py."""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Sequence

TOOLS_DIR = Path(__file__).resolve().parent
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

import publish_release as pr  # noqa: E402 -- imported after sys.path setup for standalone tool test

SAMPLE_SHA = "3bbcff25f8a615534fd0df42b4025972bbe6f1df"
SAMPLE_SHORT = SAMPLE_SHA[:12]


def make_assets(root: Path, mode: str) -> None:
    root.mkdir(parents=True, exist_ok=True)
    for idx, name in enumerate(pr.expected_assets(mode), start=1):
        (root / name).write_bytes(f"payload-{idx}-{name}\n".encode("utf-8"))


class PlanTests(unittest.TestCase):
    def test_push_main_plans_snapshot(self) -> None:
        plan = pr.compute_plan(
            event_name="push",
            ref_type="branch",
            ref_name="main",
            sha=SAMPLE_SHA,
            version="0.2.0",
        )
        self.assertEqual(plan["mode"], "snapshot")
        self.assertEqual(plan["tag"], f"sha-{SAMPLE_SHORT}")
        self.assertEqual(plan["publish"], "true")
        self.assertEqual(plan["build_native"], "true")
        self.assertEqual(plan["build_debug"], "false")
        self.assertEqual(plan["build_macos"], "false")
        self.assertEqual(plan["publish_github"], "true")
        self.assertEqual(plan["run_npm"], "false")
        self.assertEqual(plan["publish_npm"], "false")
        self.assertEqual(plan["commit"], SAMPLE_SHA)
        self.assertEqual(plan["short_commit"], SAMPLE_SHORT)

    def test_push_version_tag_plans_full_release(self) -> None:
        plan = pr.compute_plan(
            event_name="push",
            ref_type="tag",
            ref_name="v0.2.0",
            sha=SAMPLE_SHA,
            version="0.2.0",
            npm_version="0.2.0",
        )
        self.assertEqual(plan["mode"], "release")
        self.assertEqual(plan["tag"], "v0.2.0")
        self.assertEqual(plan["binary_release_tag"], "v0.2.0")
        self.assertEqual(plan["publish"], "true")
        self.assertEqual(plan["build_native"], "true")
        self.assertEqual(plan["build_debug"], "true")
        self.assertEqual(plan["build_macos"], "true")
        self.assertEqual(plan["publish_github"], "true")
        self.assertEqual(plan["run_npm"], "true")
        self.assertEqual(plan["publish_npm"], "true")

    def test_push_version_tag_rejects_mismatched_npm_version(self) -> None:
        with self.assertRaises(ValueError):
            pr.compute_plan(
                event_name="push",
                ref_type="tag",
                ref_name="v0.3.0",
                sha=SAMPLE_SHA,
                version="0.3.0",
                npm_version="0.3.1",
            )

    def test_push_npm_tag_plans_fast_npm_release(self) -> None:
        plan = pr.compute_plan(
            event_name="push",
            ref_type="tag",
            ref_name="npm-v0.3.1",
            sha=SAMPLE_SHA,
            version="0.3.0",
            npm_version="0.3.1",
        )
        self.assertEqual(plan["mode"], "npm")
        self.assertEqual(plan["tag"], "npm-v0.3.1")
        self.assertEqual(plan["version"], "0.3.0")
        self.assertEqual(plan["npm_version"], "0.3.1")
        self.assertEqual(plan["binary_release_tag"], "v0.3.0")
        self.assertEqual(plan["publish"], "true")
        self.assertEqual(plan["build_native"], "false")
        self.assertEqual(plan["build_debug"], "false")
        self.assertEqual(plan["build_macos"], "false")
        self.assertEqual(plan["publish_github"], "false")
        self.assertEqual(plan["run_npm"], "true")
        self.assertEqual(plan["publish_npm"], "true")
        self.assertEqual(plan["allow_native_drift"], "false")

    def test_push_npm_tag_rejects_mismatched_or_older_npm_version(self) -> None:
        with self.assertRaises(ValueError):
            pr.compute_plan(
                event_name="push",
                ref_type="tag",
                ref_name="npm-v0.3.2",
                sha=SAMPLE_SHA,
                version="0.3.0",
                npm_version="0.3.1",
            )
        with self.assertRaises(ValueError):
            pr.compute_plan(
                event_name="push",
                ref_type="tag",
                ref_name="npm-v0.2.9",
                sha=SAMPLE_SHA,
                version="0.3.0",
                npm_version="0.2.9",
            )

    def test_dispatch_npm_dry_run_and_publish(self) -> None:
        dry = pr.compute_plan(
            event_name="workflow_dispatch",
            ref_type="branch",
            ref_name="main",
            sha=SAMPLE_SHA,
            version="0.3.0",
            npm_version="0.3.1",
            input_mode="npm",
            input_publish="false",
        )
        self.assertEqual(dry["mode"], "npm")
        self.assertEqual(dry["tag"], "npm-v0.3.1")
        self.assertEqual(dry["binary_release_tag"], "v0.3.0")
        self.assertEqual(dry["build_native"], "false")
        self.assertEqual(dry["publish_github"], "false")
        self.assertEqual(dry["run_npm"], "true")
        self.assertEqual(dry["publish_npm"], "false")
        self.assertEqual(dry["allow_native_drift"], "false")

        live = pr.compute_plan(
            event_name="workflow_dispatch",
            ref_type="branch",
            ref_name="main",
            sha=SAMPLE_SHA,
            version="0.3.0",
            npm_version="0.3.1",
            input_mode="npm",
            input_publish="true",
            input_binary_release_tag="v0.2.0",
            input_allow_native_drift="true",
        )
        self.assertEqual(live["binary_release_tag"], "v0.2.0")
        self.assertEqual(live["publish_npm"], "true")
        self.assertEqual(live["allow_native_drift"], "true")

    def test_dispatch_npm_rejects_bad_binary_release_tag(self) -> None:
        for bad in (f"sha-{SAMPLE_SHORT}", "npm-v0.3.0", "main", "../v0.3.0", "bad tag"):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    pr.compute_plan(
                        event_name="workflow_dispatch",
                        ref_type="branch",
                        ref_name="main",
                        sha=SAMPLE_SHA,
                        version="0.3.0",
                        npm_version="0.3.1",
                        input_mode="npm",
                        input_publish="false",
                        input_binary_release_tag=bad,
                    )

    def test_push_mismatched_version_tag_fails(self) -> None:
        with self.assertRaises(ValueError):
            pr.compute_plan(
                event_name="push",
                ref_type="tag",
                ref_name="v0.3.0",
                sha=SAMPLE_SHA,
                version="0.2.0",
            )

    def test_push_non_main_branch_fails(self) -> None:
        with self.assertRaises(ValueError):
            pr.compute_plan(
                event_name="push",
                ref_type="branch",
                ref_name="feature/foo",
                sha=SAMPLE_SHA,
                version="0.2.0",
            )

    def test_dispatch_snapshot_dry_run(self) -> None:
        plan = pr.compute_plan(
            event_name="workflow_dispatch",
            ref_type="branch",
            ref_name="t3/test",
            sha=SAMPLE_SHA,
            version="0.2.0",
            input_mode="snapshot",
            input_publish="false",
        )
        self.assertEqual(plan["mode"], "snapshot")
        self.assertEqual(plan["tag"], f"sha-{SAMPLE_SHORT}")
        self.assertEqual(plan["publish"], "false")
        self.assertEqual(plan["publish_npm"], "false")

    def test_dispatch_release_dry_run_skips_npm(self) -> None:
        plan = pr.compute_plan(
            event_name="workflow_dispatch",
            ref_type="branch",
            ref_name="main",
            sha=SAMPLE_SHA,
            version="0.2.0",
            input_mode="release",
            input_publish="false",
        )
        self.assertEqual(plan["mode"], "release")
        self.assertEqual(plan["tag"], "v0.2.0")
        self.assertEqual(plan["build_debug"], "true")
        self.assertEqual(plan["build_macos"], "true")
        self.assertEqual(plan["publish_npm"], "false")

    def test_rejects_main_tag_and_cross_mode_tags(self) -> None:
        for mode, bad_tag in [
            ("snapshot", "main"),
            ("release", "main"),
            ("npm", "main"),
            ("snapshot", "v0.2.0"),
            ("snapshot", "npm-v0.2.1"),
            ("release", f"sha-{SAMPLE_SHORT}"),
            ("release", "npm-v0.2.1"),
            ("npm", "v0.2.0"),
            ("npm", f"sha-{SAMPLE_SHORT}"),
            ("snapshot", "bad tag"),
            ("snapshot", "bad..tag"),
        ]:
            with self.subTest(mode=mode, bad_tag=bad_tag):
                with self.assertRaises(ValueError):
                    pr.compute_plan(
                        event_name="workflow_dispatch",
                        ref_type="branch",
                        ref_name="main",
                        sha=SAMPLE_SHA,
                        version="0.2.0",
                        input_mode=mode,
                        input_publish="true",
                        input_tag=bad_tag,
                    )

    def test_rejects_bad_sha(self) -> None:
        with self.assertRaises(ValueError):
            pr.compute_plan(
                event_name="push",
                ref_type="branch",
                ref_name="main",
                sha="not-a-sha",
                version="0.2.0",
            )


class PrepareTests(unittest.TestCase):
    def test_prepare_snapshot_writes_sums_manifest_and_notes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            assets_dir = Path(td) / "assets"
            notes_path = Path(td) / "notes.md"
            make_assets(assets_dir, "snapshot")

            files = pr.prepare_assets(
                mode="snapshot",
                assets_dir=assets_dir,
                tag=f"sha-{SAMPLE_SHORT}",
                version="0.2.0",
                commit=SAMPLE_SHA,
                repo="semistrict/falsim",
                subject="Add automated main snapshots",
                notes_out=notes_path,
            )
            names = [p.name for p in files]
            self.assertEqual(len(names), len(pr.SNAPSHOT_ASSETS) + 2)
            self.assertIn("SHA256SUMS", names)
            self.assertIn("manifest.json", names)
            self.assertFalse((assets_dir / "checksums.json").exists())

            sums_lines = (assets_dir / "SHA256SUMS").read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(sums_lines), len(pr.SNAPSHOT_ASSETS))
            for line, expected_name in zip(sums_lines, pr.SNAPSHOT_ASSETS):
                digest, fname = line.split("  ")
                self.assertEqual(fname, expected_name)
                expected_digest = hashlib.sha256((assets_dir / fname).read_bytes()).hexdigest()
                self.assertEqual(digest, expected_digest)

            manifest = json.loads((assets_dir / "manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(manifest["schema_version"], 1)
            self.assertEqual(manifest["mode"], "snapshot")
            self.assertEqual(manifest["commit"], SAMPLE_SHA)
            self.assertEqual(manifest["short_commit"], SAMPLE_SHORT)
            self.assertEqual(manifest["tag"], f"sha-{SAMPLE_SHORT}")
            self.assertEqual(set(manifest["assets"].keys()), set(pr.SNAPSHOT_ASSETS))

            notes = notes_path.read_text(encoding="utf-8")
            self.assertIn(SAMPLE_SHA, notes)
            self.assertIn("Add automated main snapshots", notes)
            self.assertIn(f'TAG="sha-{SAMPLE_SHORT}"', notes)
            self.assertIn("sha256sum -c --ignore-missing SHA256SUMS", notes)

    def test_prepare_release_writes_checksums_json(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            assets_dir = Path(td) / "assets"
            make_assets(assets_dir, "release")

            files = pr.prepare_assets(
                mode="release",
                assets_dir=assets_dir,
                tag="v0.2.0",
                version="0.2.0",
                commit=SAMPLE_SHA,
                repo="semistrict/falsim",
            )
            self.assertIn("checksums.json", [p.name for p in files])
            checksums = json.loads((assets_dir / "checksums.json").read_text(encoding="utf-8"))
            self.assertEqual(checksums["releaseTag"], "v0.2.0")
            self.assertEqual(
                set(checksums.keys()),
                {"releaseTag", *pr.NPM_ARCHIVE_ASSETS},
            )

    def test_prepare_fails_closed_on_missing_or_empty_asset(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            assets_dir = Path(td) / "assets"
            make_assets(assets_dir, "snapshot")
            (assets_dir / "vmlinux-linux-amd64").unlink()
            with self.assertRaises(FileNotFoundError):
                pr.prepare_assets(
                    mode="snapshot",
                    assets_dir=assets_dir,
                    tag=f"sha-{SAMPLE_SHORT}",
                    version="0.2.0",
                    commit=SAMPLE_SHA,
                    repo="semistrict/falsim",
                )

            (assets_dir / "vmlinux-linux-amd64").write_bytes(b"")
            with self.assertRaises(ValueError):
                pr.prepare_assets(
                    mode="snapshot",
                    assets_dir=assets_dir,
                    tag=f"sha-{SAMPLE_SHORT}",
                    version="0.2.0",
                    commit=SAMPLE_SHA,
                    repo="semistrict/falsim",
                )


class PruneSelectionTests(unittest.TestCase):
    def _mk_rel(
        self,
        rel_id: int,
        tag: str,
        published_at: dt.datetime,
        *,
        prerelease: bool = True,
        draft: bool = False,
    ) -> dict:
        return {
            "id": rel_id,
            "tag_name": tag,
            "prerelease": prerelease,
            "draft": draft,
            "published_at": published_at.strftime("%Y-%m-%dT%H:%M:%SZ"),
        }

    def test_keeps_recent_and_minimum_count_and_non_snapshots(self) -> None:
        now = dt.datetime(2026, 12, 29, 12, 0, 0, tzinfo=dt.timezone.utc)
        releases = [
            # Stable release > 60d old must never be pruned.
            self._mk_rel(1, "v0.1.0", now - dt.timedelta(days=200), prerelease=False),
            # Unrelated prerelease tag must never be pruned.
            self._mk_rel(2, "case-studies", now - dt.timedelta(days=200), prerelease=True),
            # Draft snapshot must never be pruned by retention.
            self._mk_rel(3, "sha-aaaaaaaaaaaa", now - dt.timedelta(days=200), draft=True),
            # Current snapshot (brand new).
            self._mk_rel(100, f"sha-{SAMPLE_SHORT}", now),
            # 2nd newest, old (>60d) but within keep_min=3 -> keep.
            self._mk_rel(99, "sha-000000000001", now - dt.timedelta(days=90)),
            # 3rd newest, old (>60d) but within keep_min=3 -> keep.
            self._mk_rel(98, "sha-000000000002", now - dt.timedelta(days=95)),
            # 4th newest, beyond keep_min=3 AND > 60d -> PRUNE.
            self._mk_rel(97, "sha-000000000003", now - dt.timedelta(days=100)),
            # 5th newest, beyond keep_min=3 AND > 60d -> PRUNE.
            self._mk_rel(96, "sha-000000000004", now - dt.timedelta(days=120)),
        ]
        pruned = pr.select_snapshots_to_prune(
            releases,
            current_tag=f"sha-{SAMPLE_SHORT}",
            now=now,
            keep_min=3,
            keep_days=60,
        )
        self.assertEqual([r["tag_name"] for r in pruned], ["sha-000000000003", "sha-000000000004"])

    def test_keeps_everything_within_age_window_even_above_keep_min(self) -> None:
        now = dt.datetime(2026, 12, 29, 12, 0, 0, tzinfo=dt.timezone.utc)
        releases = [
            self._mk_rel(i, f"sha-{i:012x}", now - dt.timedelta(days=i))
            for i in range(1, 15)
        ]
        pruned = pr.select_snapshots_to_prune(
            releases,
            current_tag="sha-000000000001",
            now=now,
            keep_min=3,
            keep_days=60,
        )
        self.assertEqual(pruned, [])

    def test_reserves_slot_when_current_tag_not_yet_in_list_api(self) -> None:
        now = dt.datetime(2026, 12, 29, 12, 0, 0, tzinfo=dt.timezone.utc)
        releases = [
            self._mk_rel(10, "sha-00000000000a", now - dt.timedelta(days=70)),
            self._mk_rel(9, "sha-000000000009", now - dt.timedelta(days=80)),
            self._mk_rel(8, "sha-000000000008", now - dt.timedelta(days=90)),
        ]
        pruned = pr.select_snapshots_to_prune(
            releases,
            current_tag=f"sha-{SAMPLE_SHORT}",
            now=now,
            keep_min=3,
            keep_days=60,
        )
        # current_tag takes 1 of the 3 slots, so 000a and 0009 stay, 0008 prunes.
        self.assertEqual([r["tag_name"] for r in pruned], ["sha-000000000008"])

    def test_custom_non_sha_tag_does_not_shrink_keep_min(self) -> None:
        now = dt.datetime(2026, 12, 29, 12, 0, 0, tzinfo=dt.timezone.utc)
        releases = [
            self._mk_rel(10, "sha-00000000000a", now - dt.timedelta(days=70)),
            self._mk_rel(9, "sha-000000000009", now - dt.timedelta(days=80)),
            self._mk_rel(8, "sha-000000000008", now - dt.timedelta(days=90)),
        ]
        pruned = pr.select_snapshots_to_prune(
            releases,
            current_tag="manual-snapshot",
            now=now,
            keep_min=3,
            keep_days=60,
        )
        self.assertEqual(pruned, [])


class PublishFlowTests(unittest.TestCase):
    def test_snapshot_publish_cleans_stale_draft_creates_atomically_and_prunes(self) -> None:
        now = dt.datetime(2026, 12, 29, 12, 0, 0, tzinfo=dt.timezone.utc)
        tag = f"sha-{SAMPLE_SHORT}"
        calls: list[list[str]] = []

        stale_list = [
            [
                {"id": 500, "tag_name": tag, "draft": True, "prerelease": True},
                {
                    "id": 401,
                    "tag_name": "sha-111111111111",
                    "draft": False,
                    "prerelease": True,
                    "published_at": "2026-09-01T00:00:00Z",
                },
                {
                    "id": 400,
                    "tag_name": "sha-222222222222",
                    "draft": False,
                    "prerelease": True,
                    "published_at": "2026-08-01T00:00:00Z",
                },
            ]
        ]

        def fake_runner(argv: Sequence[str]) -> pr.CommandResult:
            cmd = list(argv)
            calls.append(cmd)
            if cmd[:3] == ["gh", "api", f"repos/semistrict/falsim/releases/tags/{tag}"]:
                return pr.CommandResult(1, "", "gh: Not Found (HTTP 404)")
            if cmd[:4] == ["gh", "api", "--paginate", "--slurp"]:
                return pr.CommandResult(0, json.dumps(stale_list), "")
            if cmd[:3] == ["gh", "api", "-X"] and cmd[3] == "DELETE":
                # Simulate concurrent 404 on tag delete to verify graceful handling.
                if cmd[4].endswith("/git/refs/tags/sha-222222222222"):
                    return pr.CommandResult(1, "", "gh: Reference does not exist (HTTP 422)")
                return pr.CommandResult(0, "", "")
            return pr.CommandResult(0, "", "")

        with tempfile.TemporaryDirectory() as td:
            assets_dir = Path(td) / "assets"
            notes_path = Path(td) / "notes.md"
            make_assets(assets_dir, "snapshot")
            pr.prepare_assets(
                mode="snapshot",
                assets_dir=assets_dir,
                tag=tag,
                version="0.2.0",
                commit=SAMPLE_SHA,
                repo="semistrict/falsim",
                notes_out=notes_path,
            )

            res = pr.publish_release(
                mode="snapshot",
                repo="semistrict/falsim",
                tag=tag,
                version="0.2.0",
                commit=SAMPLE_SHA,
                assets_dir=assets_dir,
                notes_file=notes_path,
                prune=True,
                keep_min=2,
                keep_days=60,
                now=now,
                runner=fake_runner,
            )

        self.assertEqual(res["action"], "published")
        self.assertEqual(res["deleted_drafts"], [500])
        self.assertEqual(res["pruned_tags"], ["sha-222222222222"])

        create_cmds = [c for c in calls if c[:3] == ["gh", "release", "create"]]
        edit_cmds = [c for c in calls if c[:3] == ["gh", "release", "edit"]]
        self.assertEqual(len(create_cmds), 1)
        self.assertIn("--draft", create_cmds[0])
        self.assertIn("--prerelease", create_cmds[0])
        self.assertIn("--latest=false", create_cmds[0])
        self.assertEqual(len(edit_cmds), 1)
        self.assertIn("--draft=false", edit_cmds[0])
        self.assertIn("--prerelease", edit_cmds[0])
        self.assertIn("--latest=false", edit_cmds[0])

    def test_snapshot_publish_is_immutable_when_already_published(self) -> None:
        tag = f"sha-{SAMPLE_SHORT}"
        calls: list[list[str]] = []

        def fake_runner(argv: Sequence[str]) -> pr.CommandResult:
            cmd = list(argv)
            calls.append(cmd)
            if cmd[:3] == ["gh", "api", f"repos/semistrict/falsim/releases/tags/{tag}"]:
                return pr.CommandResult(0, json.dumps({"id": 77, "tag_name": tag}), "")
            return pr.CommandResult(0, "[]", "")

        with tempfile.TemporaryDirectory() as td:
            assets_dir = Path(td) / "assets"
            notes_path = Path(td) / "notes.md"
            make_assets(assets_dir, "snapshot")
            pr.prepare_assets(
                mode="snapshot",
                assets_dir=assets_dir,
                tag=tag,
                version="0.2.0",
                commit=SAMPLE_SHA,
                repo="semistrict/falsim",
                notes_out=notes_path,
            )

            res = pr.publish_release(
                mode="snapshot",
                repo="semistrict/falsim",
                tag=tag,
                version="0.2.0",
                commit=SAMPLE_SHA,
                assets_dir=assets_dir,
                notes_file=notes_path,
                prune=False,
                runner=fake_runner,
            )

        self.assertEqual(res["action"], "skipped_existing")
        self.assertEqual(len(calls), 1)

    def test_release_publish_clobbers_existing_version_tag(self) -> None:
        calls: list[list[str]] = []

        def fake_runner(argv: Sequence[str]) -> pr.CommandResult:
            cmd = list(argv)
            calls.append(cmd)
            if cmd[:3] == ["gh", "api", "repos/semistrict/falsim/releases/tags/v0.2.0"]:
                return pr.CommandResult(0, json.dumps({"id": 88, "tag_name": "v0.2.0"}), "")
            return pr.CommandResult(0, "", "")

        with tempfile.TemporaryDirectory() as td:
            assets_dir = Path(td) / "assets"
            make_assets(assets_dir, "release")
            pr.prepare_assets(
                mode="release",
                assets_dir=assets_dir,
                tag="v0.2.0",
                version="0.2.0",
                commit=SAMPLE_SHA,
                repo="semistrict/falsim",
            )

            res = pr.publish_release(
                mode="release",
                repo="semistrict/falsim",
                tag="v0.2.0",
                version="0.2.0",
                commit=SAMPLE_SHA,
                assets_dir=assets_dir,
                runner=fake_runner,
            )

        self.assertEqual(res["action"], "updated_existing")
        upload_cmds = [c for c in calls if c[:3] == ["gh", "release", "upload"]]
        self.assertEqual(len(upload_cmds), 1)
        self.assertIn("--clobber", upload_cmds[0])


class NpmFastReleaseTests(unittest.TestCase):
    def test_verify_npm_base_commit_allows_ts_ui_and_docs_only(self) -> None:
        changed = [
            "sdk/ts/sdk/src/cluster.ts",
            "sdk/ts/guest/src/index.ts",
            "ui/src/routes/index.tsx",
            "npm/falsim/package.json",
            "npm/falsim/bin/falsim.js",
            "examples/ping-pong/index.ts",
            "docs/releases.md",
            "pnpm-lock.yaml",
        ]

        def fake_runner(argv: Sequence[str]) -> pr.CommandResult:
            if argv[:2] == ["git", "rev-parse"]:
                return pr.CommandResult(0, SAMPLE_SHA + "\n", "")
            if argv[:4] == ["git", "-c", "core.quotePath=false", "diff"]:
                return pr.CommandResult(0, "\0".join(changed) + "\0", "")
            raise AssertionError(f"unexpected command: {argv}")

        native = pr.verify_npm_base_commit(
            binary_release_tag="v0.3.0",
            runner=fake_runner,
        )
        self.assertEqual(native, [])

    def test_verify_npm_base_commit_blocks_native_and_proto_changes(self) -> None:
        for native_path in (
            "crates/falsim/src/main.rs",
            "proto/falsim/cluster/v1/cluster.proto",
            "Cargo.toml",
            "Cargo.lock",
            "VERSION",
            "guest/linux/patches/0001.patch",
            "nix/release.nix",
            "flake.lock",
            "sdk/c/libvoidstar.c",
            "tools/bundle-darwin-release.sh",
        ):
            with self.subTest(native_path=native_path):
                def fake_runner(argv: Sequence[str], p: str = native_path) -> pr.CommandResult:
                    if argv[:2] == ["git", "rev-parse"]:
                        return pr.CommandResult(0, SAMPLE_SHA + "\n", "")
                    if argv[:4] == ["git", "-c", "core.quotePath=false", "diff"]:
                        return pr.CommandResult(0, f"sdk/ts/sdk/src/index.ts\0{p}\0", "")
                    raise AssertionError(f"unexpected command: {argv}")

                with self.assertRaisesRegex(RuntimeError, "native/protocol files changed"):
                    pr.verify_npm_base_commit(binary_release_tag="v0.3.0", runner=fake_runner)

                allowed = pr.verify_npm_base_commit(
                    binary_release_tag="v0.3.0",
                    allow_native_drift=True,
                    runner=fake_runner,
                )
                self.assertEqual(allowed, [native_path])

    def test_verify_npm_base_commit_fails_when_base_tag_missing(self) -> None:
        def fake_runner(argv: Sequence[str]) -> pr.CommandResult:
            return pr.CommandResult(1, "", "")

        with self.assertRaisesRegex(RuntimeError, "not present in local git refs"):
            pr.verify_npm_base_commit(binary_release_tag="v0.3.0", runner=fake_runner)

    def test_fetch_npm_checksums_normalizes_legacy_release_and_stamps_release_tag(self) -> None:
        valid_sha = "a" * 64
        release_payload = {
            "tag_name": "v0.3.0",
            "draft": False,
            "prerelease": False,
            "assets": [
                {"name": "checksums.json", "size": 256},
                *[{"name": name, "size": 1024} for name in pr.NPM_ARCHIVE_ASSETS],
            ],
        }
        remote_checksums = {name: valid_sha for name in pr.NPM_ARCHIVE_ASSETS}

        def fake_runner(argv: Sequence[str]) -> pr.CommandResult:
            if argv[:3] == ["gh", "api", "repos/semistrict/falsim/releases/tags/v0.3.0"]:
                return pr.CommandResult(0, json.dumps(release_payload), "")
            if argv[:3] == ["gh", "release", "download"]:
                out_idx = argv.index("--output") + 1
                Path(argv[out_idx]).write_text(json.dumps(remote_checksums), encoding="utf-8")
                return pr.CommandResult(0, "", "")
            raise AssertionError(f"unexpected command: {argv}")

        with tempfile.TemporaryDirectory() as td:
            out_path = Path(td) / "checksums.json"
            staged = pr.fetch_npm_checksums(
                repo="semistrict/falsim",
                binary_release_tag="v0.3.0",
                output_path=out_path,
                runner=fake_runner,
            )
            self.assertEqual(staged["releaseTag"], "v0.3.0")
            written = json.loads(out_path.read_text(encoding="utf-8"))
            self.assertEqual(written, staged)

    def test_fetch_npm_checksums_fails_closed_without_clobbering_existing_file(self) -> None:
        valid_sha = "b" * 64
        base_assets = [
            {"name": "checksums.json", "size": 256},
            *[{"name": name, "size": 1024} for name in pr.NPM_ARCHIVE_ASSETS],
        ]

        cases = [
            (
                "draft release",
                {"tag_name": "v0.3.0", "draft": True, "prerelease": False, "assets": base_assets},
                None,
                "draft release",
            ),
            (
                "prerelease",
                {"tag_name": "v0.3.0", "draft": False, "prerelease": True, "assets": base_assets},
                None,
                "prerelease",
            ),
            (
                "missing archive asset",
                {
                    "tag_name": "v0.3.0",
                    "draft": False,
                    "prerelease": False,
                    "assets": [{"name": "checksums.json", "size": 256}],
                },
                None,
                "missing required non-empty assets",
            ),
            (
                "truncated sha",
                {"tag_name": "v0.3.0", "draft": False, "prerelease": False, "assets": base_assets},
                {
                    "falsim-aarch64-darwin.tar.gz": "deadbeef",
                    "falsim-aarch64-linux.tar.gz": valid_sha,
                    "falsim-x86_64-linux.tar.gz": valid_sha,
                },
                "invalid SHA-256",
            ),
            (
                "mismatched embedded releaseTag",
                {"tag_name": "v0.3.0", "draft": False, "prerelease": False, "assets": base_assets},
                {
                    "releaseTag": "v0.2.0",
                    **{name: valid_sha for name in pr.NPM_ARCHIVE_ASSETS},
                },
                "mismatched releaseTag",
            ),
        ]

        for label, rel_json, chk_json, err_re in cases:
            with self.subTest(case=label):
                def fake_runner(
                    argv: Sequence[str],
                    rj: dict = rel_json,
                    cj: dict | None = chk_json,
                ) -> pr.CommandResult:
                    if argv[:2] == ["gh", "api"]:
                        return pr.CommandResult(0, json.dumps(rj), "")
                    if argv[:3] == ["gh", "release", "download"]:
                        assert cj is not None
                        out_idx = argv.index("--output") + 1
                        Path(argv[out_idx]).write_text(json.dumps(cj), encoding="utf-8")
                        return pr.CommandResult(0, "", "")
                    raise AssertionError(f"unexpected command: {argv}")

                with tempfile.TemporaryDirectory() as td:
                    out_path = Path(td) / "checksums.json"
                    sentinel = '{"sentinel": true}\n'
                    out_path.write_text(sentinel, encoding="utf-8")
                    with self.assertRaisesRegex(RuntimeError, err_re):
                        pr.fetch_npm_checksums(
                            repo="semistrict/falsim",
                            binary_release_tag="v0.3.0",
                            output_path=out_path,
                            runner=fake_runner,
                        )
                    self.assertEqual(out_path.read_text(encoding="utf-8"), sentinel)

    def test_set_version_npm_mode_bumps_only_ts_manifests(self) -> None:
        import subprocess

        set_version_bin = TOOLS_DIR / "set-version"
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "VERSION").write_text("0.3.0\n", encoding="utf-8")
            (root / "Cargo.toml").write_text('[workspace.package]\nversion = "0.3.0"\n', encoding="utf-8")
            for rel in (
                "npm/falsim/package.json",
                "ui/package.json",
                "sdk/ts/guest/package.json",
                "sdk/ts/sdk/package.json",
            ):
                p = root / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(json.dumps({"name": rel, "version": "0.3.0"}, indent=2) + "\n", encoding="utf-8")

            ok = subprocess.run(
                [sys.executable, str(set_version_bin), "--npm", "--root", str(root), "0.3.1"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(ok.returncode, 0, ok.stderr)
            self.assertEqual((root / "VERSION").read_text(encoding="utf-8").strip(), "0.3.0")
            self.assertIn('version = "0.3.0"', (root / "Cargo.toml").read_text(encoding="utf-8"))
            for rel in (
                "npm/falsim/package.json",
                "ui/package.json",
                "sdk/ts/guest/package.json",
                "sdk/ts/sdk/package.json",
            ):
                data = json.loads((root / rel).read_text(encoding="utf-8"))
                self.assertEqual(data["version"], "0.3.1")

            older = subprocess.run(
                [sys.executable, str(set_version_bin), "--npm", "--root", str(root), "0.2.9"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(older.returncode, 0)
            self.assertIn("cannot be older than native VERSION", older.stderr)


if __name__ == "__main__":
    unittest.main()
