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
        self.assertEqual(plan["build_debug"], "false")
        self.assertEqual(plan["build_macos"], "false")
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
        )
        self.assertEqual(plan["mode"], "release")
        self.assertEqual(plan["tag"], "v0.2.0")
        self.assertEqual(plan["publish"], "true")
        self.assertEqual(plan["build_debug"], "true")
        self.assertEqual(plan["build_macos"], "true")
        self.assertEqual(plan["publish_npm"], "true")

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
            ("snapshot", "v0.2.0"),
            ("release", f"sha-{SAMPLE_SHORT}"),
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
            self.assertEqual(set(checksums.keys()), set(pr.NPM_ARCHIVE_ASSETS))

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


if __name__ == "__main__":
    unittest.main()
