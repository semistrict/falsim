#!/usr/bin/env python3
"""Unit tests for tools/publish_release.py."""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import stat
import sys
import tempfile
import threading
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
        self.assertEqual(plan["reused_binaries"], "false")
        self.assertEqual(plan["run_npm"], "false")
        self.assertEqual(plan["publish_cargo"], "false")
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
        self.assertEqual(plan["release_version"], "0.2.0")
        self.assertEqual(plan["binary_release_tag"], "v0.2.0")
        self.assertEqual(plan["reused_binaries"], "false")
        self.assertEqual(plan["publish"], "true")
        self.assertEqual(plan["build_native"], "true")
        self.assertEqual(plan["build_debug"], "true")
        self.assertEqual(plan["build_macos"], "true")
        self.assertEqual(plan["run_npm"], "true")
        self.assertEqual(plan["publish_cargo"], "true")
        self.assertEqual(plan["publish_npm"], "true")

    def test_push_version_tag_supports_decoupled_npm_and_rust_versions(self) -> None:
        npm_bumped = pr.compute_plan(
            event_name="push",
            ref_type="tag",
            ref_name="v0.3.1",
            sha=SAMPLE_SHA,
            version="0.3.0",
            npm_version="0.3.1",
        )
        self.assertEqual(npm_bumped["mode"], "release")
        self.assertEqual(npm_bumped["tag"], "v0.3.1")
        self.assertEqual(npm_bumped["version"], "0.3.0")
        self.assertEqual(npm_bumped["npm_version"], "0.3.1")
        self.assertEqual(npm_bumped["release_version"], "0.3.1")
        self.assertEqual(npm_bumped["publish_cargo"], "false")

        rust_bumped = pr.compute_plan(
            event_name="push",
            ref_type="tag",
            ref_name="v0.4.0",
            sha=SAMPLE_SHA,
            version="0.4.0",
            npm_version="0.3.1",
        )
        self.assertEqual(rust_bumped["tag"], "v0.4.0")
        self.assertEqual(rust_bumped["release_version"], "0.4.0")
        self.assertEqual(rust_bumped["publish_cargo"], "true")

        with self.assertRaises(ValueError):
            pr.compute_plan(
                event_name="push",
                ref_type="tag",
                ref_name="v0.5.0",
                sha=SAMPLE_SHA,
                version="0.4.0",
                npm_version="0.3.1",
            )

    def test_manual_release_does_not_publish_crates(self) -> None:
        for publish in ("true", "false"):
            plan = pr.compute_plan(
                event_name="workflow_dispatch",
                ref_type="branch",
                ref_name="main",
                sha=SAMPLE_SHA,
                version="0.6.0",
                input_mode="release",
                input_publish=publish,
            )
            self.assertEqual(plan["publish_cargo"], "false")

    def test_dispatch_release_defaults_to_higher_version_and_respects_force_native(self) -> None:
        plan = pr.compute_plan(
            event_name="workflow_dispatch",
            ref_type="branch",
            ref_name="main",
            sha=SAMPLE_SHA,
            version="0.3.0",
            npm_version="0.3.1",
            input_mode="release",
            input_publish="false",
            input_force_native_build="true",
        )
        self.assertEqual(plan["tag"], "v0.3.1")
        self.assertEqual(plan["force_native_build"], "true")
        self.assertEqual(plan["publish_npm"], "false")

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
            self.assertIn("falsim-bpf-toolchain-linux-amd64.tar.gz", notes)
            self.assertIn("falsim-bpf-toolchain-linux-arm64.tar.gz", notes)
            self.assertIn("FALSIM_BPF_TOOLCHAIN_DIR", notes)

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
        calls_lock = threading.Lock()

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
            with calls_lock:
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
        upload_cmds = [c for c in calls if c[:3] == ["gh", "release", "upload"]]
        edit_cmds = [c for c in calls if c[:3] == ["gh", "release", "edit"]]
        self.assertEqual(len(create_cmds), 1)
        self.assertIn("--draft", create_cmds[0])
        self.assertIn("--prerelease", create_cmds[0])
        self.assertIn("--latest=false", create_cmds[0])
        self.assertEqual(len(upload_cmds), len(pr.SNAPSHOT_ASSETS) + 2)
        for cmd in upload_cmds:
            self.assertIn("--clobber", cmd)
        self.assertEqual(len(edit_cmds), 1)
        self.assertIn("--draft=false", edit_cmds[0])
        self.assertIn("--prerelease", edit_cmds[0])
        self.assertIn("--latest=false", edit_cmds[0])

    def test_parallel_upload_failure_leaves_draft_unpublished(self) -> None:
        calls: list[list[str]] = []
        calls_lock = threading.Lock()

        def fake_runner(argv: Sequence[str]) -> pr.CommandResult:
            cmd = list(argv)
            with calls_lock:
                calls.append(cmd)
            if cmd[:3] == ["gh", "api", "repos/semistrict/falsim/releases/tags/v0.2.0"]:
                return pr.CommandResult(1, "", "gh: Not Found (HTTP 404)")
            if cmd[:4] == ["gh", "api", "--paginate", "--slurp"]:
                return pr.CommandResult(0, "[]", "")
            if cmd[:3] == ["gh", "release", "upload"] and cmd[-1].endswith("manifest.json"):
                return pr.CommandResult(1, "", "upload failed")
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
            with self.assertRaises(RuntimeError):
                pr.publish_release(
                    mode="release",
                    repo="semistrict/falsim",
                    tag="v0.2.0",
                    version="0.2.0",
                    commit=SAMPLE_SHA,
                    assets_dir=assets_dir,
                    runner=fake_runner,
                )

        edit_cmds = [c for c in calls if c[:3] == ["gh", "release", "edit"]]
        self.assertEqual(edit_cmds, [])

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
        calls_lock = threading.Lock()

        def fake_runner(argv: Sequence[str]) -> pr.CommandResult:
            cmd = list(argv)
            with calls_lock:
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
        self.assertEqual(len(upload_cmds), len(pr.RELEASE_ASSETS) + 3)
        uploaded_names = {Path(cmd[-1]).name for cmd in upload_cmds}
        self.assertEqual(
            uploaded_names,
            {*pr.RELEASE_ASSETS, "SHA256SUMS", "manifest.json", "checksums.json"},
        )
        for cmd in upload_cmds:
            self.assertIn("--clobber", cmd)


class AutoBinaryReuseTests(unittest.TestCase):
    def _full_assets(self) -> list[dict]:
        return [
            {"name": "checksums.json", "size": 256},
            *[{"name": name, "size": 1024} for name in pr.NPM_ARCHIVE_ASSETS],
        ]

    def test_select_latest_native_release_skips_reused_draft_prerelease_and_newer(self) -> None:
        releases = [
            {
                "id": 10,
                "tag_name": "v0.2.0",
                "draft": False,
                "prerelease": False,
                "published_at": "2026-12-20T00:00:00Z",
                "assets": self._full_assets(),
            },
            {
                "id": 20,
                "tag_name": "v0.3.0",
                "draft": False,
                "prerelease": False,
                "published_at": "2026-12-28T00:00:00Z",
                "assets": self._full_assets(),
            },
            # Chained TS-only release with no binary archives: must be skipped!
            {
                "id": 30,
                "tag_name": "v0.3.1",
                "draft": False,
                "prerelease": False,
                "published_at": "2026-12-29T00:00:00Z",
                "assets": [
                    {"name": "checksums.json", "size": 256},
                    {"name": "manifest.json", "size": 512},
                ],
            },
            # Draft / prerelease / snapshot must be skipped.
            {
                "id": 31,
                "tag_name": "v0.3.2-rc.1",
                "draft": False,
                "prerelease": True,
                "published_at": "2026-12-29T01:00:00Z",
                "assets": self._full_assets(),
            },
            {
                "id": 32,
                "tag_name": f"sha-{SAMPLE_SHORT}",
                "draft": False,
                "prerelease": True,
                "published_at": "2026-12-29T02:00:00Z",
                "assets": self._full_assets(),
            },
            # Newer release than current_tag (backfill scenario) must be skipped.
            {
                "id": 40,
                "tag_name": "v0.4.0",
                "draft": False,
                "prerelease": False,
                "published_at": "2026-12-30T00:00:00Z",
                "assets": self._full_assets(),
            },
        ]
        chosen = pr.select_latest_native_release(releases, current_tag="v0.3.2")
        self.assertIsNotNone(chosen)
        assert chosen is not None
        self.assertEqual(chosen["tag_name"], "v0.3.0")

    def test_find_native_changes_ignores_ts_only_and_pure_version_bumps(self) -> None:
        old_cargo = '[workspace.package]\nversion = "0.3.0"\n\n[workspace.dependencies]\nanyhow = "1"\n'
        new_cargo = '[workspace.package]\nversion = "0.3.1"\n\n[workspace.dependencies]\nanyhow = "1"\n'
        old_crate = '[dependencies]\nfalsim-trace = { version = "0.3.0", path = "../falsim-trace" }\n'
        new_crate = '[dependencies]\nfalsim-trace = { version = "0.3.1", path = "../falsim-trace" }\n'
        old_lock = (
            '[[package]]\nname = "anyhow"\nversion = "1.0.90"\n\n'
            '[[package]]\nname = "falsim"\nversion = "0.3.0"\n\n'
            '[[package]]\nname = "falsim-core"\nversion = "0.3.0"\n'
        )
        new_lock = (
            '[[package]]\nname = "anyhow"\nversion = "1.0.90"\n\n'
            '[[package]]\nname = "falsim"\nversion = "0.3.1"\n\n'
            '[[package]]\nname = "falsim-core"\nversion = "0.3.1"\n'
        )
        changed = [
            "VERSION",
            "Cargo.toml",
            "Cargo.lock",
            "crates/falsim/Cargo.toml",
            "sdk/ts/sdk/src/cluster.ts",
            "npm/falsim/package.json",
            "docs/releases.md",
        ]
        files = {
            "refs/tags/v0.3.0:VERSION": "0.3.0\n",
            "HEAD:VERSION": "0.3.1\n",
            "refs/tags/v0.3.0:Cargo.toml": old_cargo,
            "HEAD:Cargo.toml": new_cargo,
            "refs/tags/v0.3.0:crates/falsim/Cargo.toml": old_crate,
            "HEAD:crates/falsim/Cargo.toml": new_crate,
            "refs/tags/v0.3.0:Cargo.lock": old_lock,
            "HEAD:Cargo.lock": new_lock,
        }

        def fake_runner(argv: Sequence[str]) -> pr.CommandResult:
            if argv[:2] == ["git", "rev-parse"]:
                return pr.CommandResult(0, SAMPLE_SHA + "\n", "")
            if argv[:4] == ["git", "-c", "core.quotePath=false", "diff"]:
                return pr.CommandResult(0, "\0".join(changed) + "\0", "")
            if argv[:2] == ["git", "show"]:
                key = argv[2]
                if key in files:
                    return pr.CommandResult(0, files[key], "")
                return pr.CommandResult(1, "", "not found")
            raise AssertionError(f"unexpected command: {argv}")

        self.assertEqual(
            pr.find_native_changes_between(base_tag="v0.3.0", runner=fake_runner),
            [],
        )

    def test_find_native_changes_detects_dependency_or_rust_or_proto_edits(self) -> None:
        old_lock = (
            '[[package]]\nname = "anyhow"\nversion = "1.0.90"\n\n'
            '[[package]]\nname = "falsim"\nversion = "0.3.0"\n'
        )
        dep_bumped_lock = (
            '[[package]]\nname = "anyhow"\nversion = "1.0.91"\n\n'
            '[[package]]\nname = "falsim"\nversion = "0.3.1"\n'
        )
        files = {
            "refs/tags/v0.3.0:VERSION": "0.3.0\n",
            "HEAD:VERSION": "0.3.1\n",
            "refs/tags/v0.3.0:Cargo.lock": old_lock,
            "HEAD:Cargo.lock": dep_bumped_lock,
        }

        def lock_runner(argv: Sequence[str]) -> pr.CommandResult:
            if argv[:2] == ["git", "rev-parse"]:
                return pr.CommandResult(0, SAMPLE_SHA + "\n", "")
            if argv[:4] == ["git", "-c", "core.quotePath=false", "diff"]:
                return pr.CommandResult(0, "Cargo.lock\0sdk/ts/sdk/src/index.ts\0", "")
            if argv[:2] == ["git", "show"]:
                return pr.CommandResult(0, files.get(argv[2], ""), "")
            raise AssertionError(f"unexpected command: {argv}")

        self.assertEqual(
            pr.find_native_changes_between(base_tag="v0.3.0", runner=lock_runner),
            ["Cargo.lock"],
        )

        for native_path in (
            "crates/falsim/src/main.rs",
            "proto/falsim/cluster/v1/cluster.proto",
            "guest/linux/patches/0001.patch",
            "nix/release.nix",
            "flake.lock",
            "sdk/c/libvoidstar.c",
            "tools/build-bpf-toolchain-bundle.sh",
            "tools/bundle-darwin-release.sh",
            "tools/install-bpf-toolchain.sh",
            "desktop/main.mjs",
            "ui/src/routes/index.tsx",
        ):
            with self.subTest(native_path=native_path):
                def path_runner(argv: Sequence[str], p: str = native_path) -> pr.CommandResult:
                    if argv[:2] == ["git", "rev-parse"]:
                        return pr.CommandResult(0, SAMPLE_SHA + "\n", "")
                    if argv[:4] == ["git", "-c", "core.quotePath=false", "diff"]:
                        return pr.CommandResult(0, f"sdk/ts/sdk/src/index.ts\0{p}\0", "")
                    if argv[:2] == ["git", "show"]:
                        return pr.CommandResult(0, "0.3.0\n", "")
                    raise AssertionError(f"unexpected command: {argv}")

                self.assertEqual(
                    pr.find_native_changes_between(base_tag="v0.3.0", runner=path_runner),
                    [native_path],
                )

    def test_resolve_binary_reuse_auto_skips_native_builds_when_only_ts_changed(self) -> None:
        base_plan = pr.compute_plan(
            event_name="push",
            ref_type="tag",
            ref_name="v0.3.1",
            sha=SAMPLE_SHA,
            version="0.3.0",
            npm_version="0.3.1",
        )
        releases_json = json.dumps(
            [
                [
                    {
                        "id": 20,
                        "tag_name": "v0.3.0",
                        "draft": False,
                        "prerelease": False,
                        "published_at": "2026-12-28T00:00:00Z",
                        "assets": self._full_assets(),
                    }
                ]
            ]
        )
        fetched = False

        def fake_runner(argv: Sequence[str]) -> pr.CommandResult:
            nonlocal fetched
            if argv[:4] == ["gh", "api", "--paginate", "--slurp"]:
                return pr.CommandResult(0, releases_json, "")
            if argv[:2] == ["git", "rev-parse"]:
                return pr.CommandResult(0 if fetched else 1, SAMPLE_SHA + "\n" if fetched else "", "")
            if argv[:2] == ["git", "fetch"]:
                fetched = True
                return pr.CommandResult(0, "", "")
            if argv[:4] == ["git", "-c", "core.quotePath=false", "diff"]:
                return pr.CommandResult(0, "sdk/ts/sdk/src/cluster.ts\0npm/falsim/package.json\0", "")
            if argv[:2] == ["git", "show"]:
                return pr.CommandResult(0, "0.3.0\n", "")
            raise AssertionError(f"unexpected command: {argv}")

        resolved, reason = pr.resolve_binary_reuse(
            base_plan, repo="semistrict/falsim", runner=fake_runner
        )
        self.assertIn("reusing v0.3.0 binaries", reason)
        self.assertEqual(resolved["build_native"], "false")
        self.assertEqual(resolved["build_debug"], "false")
        self.assertEqual(resolved["build_macos"], "false")
        self.assertEqual(resolved["reused_binaries"], "true")
        self.assertEqual(resolved["binary_release_tag"], "v0.3.0")
        self.assertEqual(resolved["run_npm"], "true")
        self.assertEqual(resolved["publish_npm"], "true")

    def test_resolve_binary_reuse_fails_closed_on_force_or_errors(self) -> None:
        forced_plan = pr.compute_plan(
            event_name="workflow_dispatch",
            ref_type="branch",
            ref_name="main",
            sha=SAMPLE_SHA,
            version="0.3.0",
            npm_version="0.3.1",
            input_mode="release",
            input_publish="true",
            input_force_native_build="true",
        )
        resolved, reason = pr.resolve_binary_reuse(
            forced_plan,
            repo="semistrict/falsim",
            runner=lambda _argv: (_ for _ in ()).throw(AssertionError("should not query")),
        )
        self.assertEqual(resolved["build_native"], "true")
        self.assertEqual(resolved["reused_binaries"], "false")
        self.assertIn("force_native_build", reason)

        normal_plan = pr.compute_plan(
            event_name="push",
            ref_type="tag",
            ref_name="v0.3.1",
            sha=SAMPLE_SHA,
            version="0.3.0",
            npm_version="0.3.1",
        )
        resolved_err, reason_err = pr.resolve_binary_reuse(
            normal_plan,
            repo="semistrict/falsim",
            runner=lambda _argv: pr.CommandResult(1, "", "api error"),
        )
        self.assertEqual(resolved_err["build_native"], "true")
        self.assertEqual(resolved_err["reused_binaries"], "false")
        self.assertIn("could not query prior releases", reason_err)

    def test_publish_reused_release_publishes_non_latest_release_pointing_to_base_tag(self) -> None:
        valid_sha = "c" * 64
        calls: list[list[str]] = []
        base_release = {
            "tag_name": "v0.3.0",
            "draft": False,
            "prerelease": False,
            "assets": self._full_assets(),
        }
        remote_checksums = {name: valid_sha for name in pr.NPM_ARCHIVE_ASSETS}

        def fake_runner(argv: Sequence[str]) -> pr.CommandResult:
            cmd = list(argv)
            calls.append(cmd)
            if cmd[:3] == ["gh", "api", "repos/semistrict/falsim/releases/tags/v0.3.0"]:
                return pr.CommandResult(0, json.dumps(base_release), "")
            if cmd[:3] == ["gh", "release", "download"]:
                out_idx = cmd.index("--output") + 1
                Path(cmd[out_idx]).write_text(json.dumps(remote_checksums), encoding="utf-8")
                return pr.CommandResult(0, "", "")
            if cmd[:3] == ["gh", "api", "repos/semistrict/falsim/releases/tags/v0.3.1"]:
                return pr.CommandResult(1, "", "gh: Not Found (HTTP 404)")
            if cmd[:4] == ["gh", "api", "--paginate", "--slurp"]:
                return pr.CommandResult(
                    0,
                    json.dumps([[{"id": 999, "tag_name": "v0.3.1", "draft": True}]]),
                    "",
                )
            return pr.CommandResult(0, "", "")

        with tempfile.TemporaryDirectory() as td:
            assets_dir = Path(td) / "assets"
            res = pr.publish_reused_release(
                repo="semistrict/falsim",
                tag="v0.3.1",
                version="0.3.0",
                npm_version="0.3.1",
                binary_release_tag="v0.3.0",
                commit=SAMPLE_SHA,
                assets_dir=assets_dir,
                runner=fake_runner,
            )
            self.assertEqual(res["action"], "published_reused")
            self.assertEqual(res["binary_release_tag"], "v0.3.0")
            self.assertEqual(res["deleted_drafts"], [999])

            chk = json.loads((assets_dir / "checksums.json").read_text(encoding="utf-8"))
            self.assertEqual(chk["releaseTag"], "v0.3.0")
            manifest = json.loads((assets_dir / "manifest.json").read_text(encoding="utf-8"))
            self.assertTrue(manifest["reused_binaries"])
            self.assertEqual(manifest["binary_release_tag"], "v0.3.0")
            self.assertEqual(manifest["npm_version"], "0.3.1")

        create_cmds = [c for c in calls if c[:3] == ["gh", "release", "create"]]
        edit_cmds = [c for c in calls if c[:3] == ["gh", "release", "edit"]]
        self.assertEqual(len(create_cmds), 1)
        self.assertIn("--latest=false", create_cmds[0])
        self.assertIn("--draft", create_cmds[0])
        self.assertEqual(len(edit_cmds), 1)
        self.assertIn("--latest=false", edit_cmds[0])
        self.assertIn("--draft=false", edit_cmds[0])

    def test_fetch_npm_checksums_normalizes_legacy_release_and_stamps_release_tag(self) -> None:
        valid_sha = "a" * 64
        release_payload = {
            "tag_name": "v0.3.0",
            "draft": False,
            "prerelease": False,
            "assets": self._full_assets(),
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
        base_assets = self._full_assets()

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

    def test_set_version_decouples_npm_and_rust_modes(self) -> None:
        import subprocess

        set_version_bin = TOOLS_DIR / "set-version"
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "VERSION").write_text("0.3.0\n", encoding="utf-8")
            (root / "Cargo.toml").write_text(
                '[workspace.package]\nversion = "0.3.0"\n', encoding="utf-8"
            )
            for crate in ("crates/falsim-init/Cargo.toml", "crates/falsim-swcount/Cargo.toml", "sdk/rust/Cargo.toml"):
                p = root / crate
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text('[package]\nversion = "0.3.0"\n', encoding="utf-8")
            py = root / "sdk/python/pyproject.toml"
            py.parent.mkdir(parents=True, exist_ok=True)
            py.write_text('[project]\nversion = "0.3.0"\n', encoding="utf-8")
            for rel in (
                "npm/falsim/package.json",
                "ui/package.json",
                "sdk/ts/guest/package.json",
                "sdk/ts/sdk/package.json",
            ):
                p = root / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(
                    json.dumps({"name": rel, "version": "0.3.0"}, indent=2) + "\n",
                    encoding="utf-8",
                )

            ok_npm = subprocess.run(
                [sys.executable, str(set_version_bin), "--npm", "--root", str(root), "0.3.1"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(ok_npm.returncode, 0, ok_npm.stderr)
            self.assertEqual((root / "VERSION").read_text(encoding="utf-8").strip(), "0.3.0")
            for rel in (
                "npm/falsim/package.json",
                "ui/package.json",
                "sdk/ts/guest/package.json",
                "sdk/ts/sdk/package.json",
            ):
                self.assertEqual(
                    json.loads((root / rel).read_text(encoding="utf-8"))["version"],
                    "0.3.1",
                )

            ok_rust = subprocess.run(
                [
                    sys.executable,
                    str(set_version_bin),
                    "--rust",
                    "--no-cargo",
                    "--root",
                    str(root),
                    "0.4.0",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(ok_rust.returncode, 0, ok_rust.stderr)
            self.assertEqual((root / "VERSION").read_text(encoding="utf-8").strip(), "0.4.0")
            self.assertIn('version = "0.4.0"', (root / "Cargo.toml").read_text(encoding="utf-8"))
            self.assertIn('version = "0.4.0"', (root / "sdk/rust/Cargo.toml").read_text(encoding="utf-8"))
            self.assertEqual(
                json.loads((root / "npm/falsim/package.json").read_text(encoding="utf-8"))["version"],
                "0.3.1",
            )

            both = subprocess.run(
                [sys.executable, str(set_version_bin), "--npm", "--rust", "0.5.0"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(both.returncode, 0)


class SnapshotReuseTests(unittest.TestCase):
    def _full_snapshot_release(self, tag: str) -> dict:
        return {
            "id": 99,
            "tag_name": tag,
            "draft": False,
            "prerelease": True,
            "assets": [
                {"name": name, "size": 1024}
                for name in (*pr.SNAPSHOT_ASSETS, "SHA256SUMS", "manifest.json")
            ],
        }

    def test_resolve_snapshot_reuse_matches_complete_snapshot(self) -> None:
        plan = pr.compute_plan(
            event_name="push",
            ref_type="tag",
            ref_name="v0.11.1",
            sha=SAMPLE_SHA,
            version="0.11.1",
            npm_version="0.11.1",
        )
        snap_tag = f"sha-{SAMPLE_SHORT}"

        def ok_runner(argv: Sequence[str]) -> pr.CommandResult:
            self.assertEqual(list(argv), ["gh", "api", f"repos/semistrict/falsim/releases/tags/{snap_tag}"])
            return pr.CommandResult(0, json.dumps(self._full_snapshot_release(snap_tag)), "")

        updated, reason = pr.resolve_snapshot_reuse(plan, repo="semistrict/falsim", runner=ok_runner)
        self.assertEqual(updated["reuse_snapshot_tag"], snap_tag)
        self.assertIn(snap_tag, reason)

    def test_resolve_snapshot_reuse_skips_when_forced_missing_draft_or_incomplete(self) -> None:
        base_plan = pr.compute_plan(
            event_name="push",
            ref_type="tag",
            ref_name="v0.11.1",
            sha=SAMPLE_SHA,
            version="0.11.1",
            npm_version="0.11.1",
        )
        snap_tag = f"sha-{SAMPLE_SHORT}"

        forced = dict(base_plan, force_native_build="true")
        res, _ = pr.resolve_snapshot_reuse(
            forced,
            repo="semistrict/falsim",
            runner=lambda _: self.fail("should not query GitHub when force_native_build=true"),
        )
        self.assertEqual(res["reuse_snapshot_tag"], "")

        # 404 (not published yet)
        res, _ = pr.resolve_snapshot_reuse(
            base_plan,
            repo="semistrict/falsim",
            runner=lambda _: pr.CommandResult(1, "", "gh: Not Found (HTTP 404)"),
        )
        self.assertEqual(res["reuse_snapshot_tag"], "")

        # Draft release
        draft_rel = self._full_snapshot_release(snap_tag)
        draft_rel["draft"] = True
        res, _ = pr.resolve_snapshot_reuse(
            base_plan,
            repo="semistrict/falsim",
            runner=lambda _: pr.CommandResult(0, json.dumps(draft_rel), ""),
        )
        self.assertEqual(res["reuse_snapshot_tag"], "")

        # Incomplete assets (missing BPF toolchain)
        incomplete = self._full_snapshot_release(snap_tag)
        incomplete["assets"] = [
            a for a in incomplete["assets"] if a["name"] != "falsim-bpf-toolchain-linux-amd64.tar.gz"
        ]
        res, _ = pr.resolve_snapshot_reuse(
            base_plan,
            repo="semistrict/falsim",
            runner=lambda _: pr.CommandResult(0, json.dumps(incomplete), ""),
        )
        self.assertEqual(res["reuse_snapshot_tag"], "")

    def test_fetch_snapshot_assets_verifies_commit_and_checksums_fail_closed(self) -> None:
        snap_tag = f"sha-{SAMPLE_SHORT}"
        with tempfile.TemporaryDirectory() as td:
            src_dir = Path(td) / "remote"
            make_assets(src_dir, "snapshot")
            pr.prepare_assets(
                mode="snapshot",
                assets_dir=src_dir,
                tag=snap_tag,
                version="0.11.1",
                commit=SAMPLE_SHA,
                repo="semistrict/falsim",
                notes_out=Path(td) / "notes.md",
            )

            def copy_runner(argv: Sequence[str], *, override: dict[str, bytes] | None = None) -> pr.CommandResult:
                cmd = list(argv)
                pattern = cmd[cmd.index("--pattern") + 1]
                output = Path(cmd[cmd.index("--output") + 1])
                if override and pattern in override:
                    output.write_bytes(override[pattern])
                else:
                    output.write_bytes((src_dir / pattern).read_bytes())
                return pr.CommandResult(0, "", "")

            out_ok = Path(td) / "out_ok"
            committed = pr.fetch_snapshot_assets(
                repo="semistrict/falsim",
                snapshot_tag=snap_tag,
                commit=SAMPLE_SHA,
                assets=["falsim-linux-amd64", "vmlinux-linux-amd64"],
                out_dir=out_ok,
                runner=copy_runner,
            )
            self.assertEqual([p.name for p in committed], ["falsim-linux-amd64", "vmlinux-linux-amd64"])
            mode = (out_ok / "falsim-linux-amd64").stat().st_mode
            self.assertTrue(bool(mode & stat.S_IXUSR))

            # Tampered asset bytes must fail closed and leave out_dir untouched.
            out_bad_sha = Path(td) / "out_bad_sha"
            with self.assertRaises(RuntimeError):
                pr.fetch_snapshot_assets(
                    repo="semistrict/falsim",
                    snapshot_tag=snap_tag,
                    commit=SAMPLE_SHA,
                    assets=["falsim-linux-amd64"],
                    out_dir=out_bad_sha,
                    runner=lambda argv: copy_runner(argv, override={"falsim-linux-amd64": b"corrupted"}),
                )
            self.assertFalse((out_bad_sha / "falsim-linux-amd64").exists())

            # Mismatched full 40-char commit in manifest.json must fail closed.
            bad_manifest = json.loads((src_dir / "manifest.json").read_text(encoding="utf-8"))
            bad_manifest["commit"] = "0" * 40
            out_bad_commit = Path(td) / "out_bad_commit"
            with self.assertRaises(RuntimeError):
                pr.fetch_snapshot_assets(
                    repo="semistrict/falsim",
                    snapshot_tag=snap_tag,
                    commit=SAMPLE_SHA,
                    assets=["vmlinux-linux-amd64"],
                    out_dir=out_bad_commit,
                    runner=lambda argv: copy_runner(
                        argv,
                        override={"manifest.json": json.dumps(bad_manifest).encode("utf-8")},
                    ),
                )
            self.assertFalse((out_bad_commit / "vmlinux-linux-amd64").exists())

            # Mismatched SHA256SUMS entry must fail closed.
            out_bad_sums = Path(td) / "out_bad_sums"
            with self.assertRaises(RuntimeError):
                pr.fetch_snapshot_assets(
                    repo="semistrict/falsim",
                    snapshot_tag=snap_tag,
                    commit=SAMPLE_SHA,
                    assets=["vmlinux-linux-amd64"],
                    out_dir=out_bad_sums,
                    runner=lambda argv: copy_runner(
                        argv,
                        override={"SHA256SUMS": f"{'a' * 64}  vmlinux-linux-amd64\n".encode("utf-8")},
                    ),
                )
            self.assertFalse((out_bad_sums / "vmlinux-linux-amd64").exists())


if __name__ == "__main__":
    unittest.main()
