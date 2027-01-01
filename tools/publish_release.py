#!/usr/bin/env python3
"""Plan, stage, publish, and prune Falsim GitHub and npm Releases.

Supports two modes sharing one asset layout and SHA-256 verification format:
  - release:  versioned release tagged v<VERSION> (or v<NPM_VERSION> when Rust
              and npm versions are decoupled). Automatically compares HEAD
              against the latest published full native release; when no native
              binary, kernel/initrd, Nix, or protobuf files changed, skips
              Linux/macOS builds and points the release and npm package at the
              previous release's verified binaries.
  - snapshot: Linux (x86_64, aarch64) immutable prerelease tagged sha-<12>
              published automatically on pushes to main (never marked latest).
"""

from __future__ import annotations

import argparse
import concurrent.futures
import datetime as dt
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Iterable, Sequence

SCHEMA_VERSION = 1
DEFAULT_KEEP_MIN = 50
DEFAULT_KEEP_DAYS = 60

SHA40_RE = re.compile(r"^[0-9a-f]{40}$")
SHA64_RE = re.compile(r"^[0-9a-f]{64}$")
SHA_TAG_RE = re.compile(r"^sha-[0-9a-f]{12}$")
VERSION_TAG_RE = re.compile(r"^v[0-9]")
SAFE_TAG_RE = re.compile(r"^[A-Za-z0-9._+-]+$")
SEMVER_RE = re.compile(
    r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)"
    r"(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?"
    r"(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$"
)

# Paths that affect the prebuilt Linux/macOS binaries, guest kernel/initrd, or
# gRPC wire protocol. Changes under these paths since the latest published
# native release trigger a full native build; pure version bumps in Cargo
# manifests/lockfiles and VERSION are recognized and do not force a rebuild.
NATIVE_PATH_EXACT = frozenset(
    {
        "Cargo.toml",
        "Cargo.lock",
        "clippy.toml",
        "VERSION",
        "flake.nix",
        "flake.lock",
        "tools/build-bpf-toolchain-bundle.sh",
        "tools/bundle-darwin-release.sh",
        "tools/darwin-launcher.sh",
        "tools/install-bpf-toolchain.sh",
        "assets/icon.png",
        "pnpm-lock.yaml",
        "pnpm-workspace.yaml",
    }
)
NATIVE_PATH_PREFIXES = (
    "desktop/",
    "ui/",
    "crates/",
    "guest/",
    "proto/",
    "sdk/c/",
    "sdk/sh/",
    "nix/",
)
VERSION_BUMP_CARGO_TOMLS = frozenset(
    {
        "Cargo.toml",
        "crates/falsim-init/Cargo.toml",
        "crates/falsim-swcount/Cargo.toml",
    }
)
VERSION_BUMP_CARGO_LOCKS = frozenset(
    {
        "Cargo.lock",
        "crates/falsim-init/Cargo.lock",
        "crates/falsim-swcount/Cargo.lock",
    }
)
CRATE_CARGO_TOML_RE = re.compile(r"^crates/[A-Za-z0-9_-]+/Cargo\.toml$")

SNAPSHOT_ASSETS = (
    "falsim-x86_64-linux.tar.gz",
    "falsim-linux-amd64",
    "vmlinux-linux-amd64",
    "initrd-linux-amd64",
    "falsim-bpf-toolchain-linux-amd64.tar.gz",
    "falsim-aarch64-linux.tar.gz",
    "falsim-linux-arm64",
    "Image-linux-arm64",
    "initrd-linux-arm64",
    "falsim-bpf-toolchain-linux-arm64.tar.gz",
)

RELEASE_ASSETS = (
    "Falsim-arm64.zip",
    "falsim-aarch64-darwin.tar.gz",
    "falsim-aarch64-linux.tar.gz",
    "falsim-x86_64-linux.tar.gz",
    "falsim-debug-aarch64-linux.tar.gz",
    "falsim-debug-x86_64-linux.tar.gz",
    "falsim-linux-amd64",
    "vmlinux-linux-amd64",
    "initrd-linux-amd64",
    "falsim-bpf-toolchain-linux-amd64.tar.gz",
    "falsim-linux-arm64",
    "Image-linux-arm64",
    "initrd-linux-arm64",
    "falsim-bpf-toolchain-linux-arm64.tar.gz",
)

NPM_ARCHIVE_ASSETS = (
    "falsim-aarch64-darwin.tar.gz",
    "falsim-aarch64-linux.tar.gz",
    "falsim-x86_64-linux.tar.gz",
)


@dataclass(frozen=True)
class CommandResult:
    returncode: int
    stdout: str
    stderr: str


Runner = Callable[[Sequence[str]], CommandResult]


def default_runner(argv: Sequence[str]) -> CommandResult:
    proc = subprocess.run(argv, capture_output=True, text=True, check=False)
    return CommandResult(proc.returncode, proc.stdout, proc.stderr)


def expected_assets(mode: str) -> tuple[str, ...]:
    if mode == "snapshot":
        return SNAPSHOT_ASSETS
    if mode == "release":
        return RELEASE_ASSETS
    raise ValueError(f"unsupported mode: {mode!r}")


def semver_key(raw: str) -> tuple[int, int, int, int, tuple[tuple[int, int | str], ...]]:
    m = SEMVER_RE.fullmatch(raw.strip())
    if not m:
        raise ValueError(f"invalid SemVer version: {raw!r}")
    major, minor, patch = int(m.group(1)), int(m.group(2)), int(m.group(3))
    pre_raw = m.group(4)
    if not pre_raw:
        return (major, minor, patch, 1, ())
    parts: list[tuple[int, int | str]] = []
    for ident in pre_raw.split("."):
        if ident.isdigit():
            parts.append((0, int(ident)))
        else:
            parts.append((1, ident))
    return (major, minor, patch, 0, tuple(parts))


def validate_tag(tag: str, mode: str) -> str:
    tag = tag.strip()
    if not tag:
        raise ValueError("release tag must not be empty")
    if tag == "main":
        raise ValueError("release tag must not be 'main' (collides with refs/heads/main)")
    if ".." in tag or not SAFE_TAG_RE.fullmatch(tag):
        raise ValueError(f"invalid release tag: {tag!r}")
    if mode == "snapshot":
        if VERSION_TAG_RE.match(tag):
            raise ValueError(f"snapshot mode refuses version tag {tag!r}")
    elif mode == "release":
        if SHA_TAG_RE.fullmatch(tag):
            raise ValueError(f"release mode refuses snapshot tag {tag!r}")
    else:
        raise ValueError(f"unsupported mode: {mode!r}")
    return tag


def validate_binary_release_tag(tag: str) -> str:
    tag = validate_tag(tag, "release")
    if not VERSION_TAG_RE.match(tag):
        raise ValueError(f"binary release tag must start with 'v<digit>', got {tag!r}")
    return tag


def compute_plan(
    *,
    event_name: str,
    ref_type: str,
    ref_name: str,
    sha: str,
    version: str,
    npm_version: str = "",
    input_mode: str = "",
    input_publish: str = "",
    input_tag: str = "",
    input_force_native_build: str = "",
) -> dict[str, str]:
    commit = sha.strip().lower()
    if not SHA40_RE.fullmatch(commit):
        raise ValueError(f"expected 40-char hex commit SHA, got {sha!r}")
    short_commit = commit[:12]

    version = version.strip()
    if not version:
        raise ValueError("VERSION must not be empty")
    raw_npm_version = npm_version.strip()
    effective_npm_version = raw_npm_version or version

    force_native_build = input_force_native_build.strip().lower() == "true"

    if event_name == "push":
        if ref_type == "tag":
            mode = "release"
            tag = ref_name.strip()
            publish = True
            allowed_versions = {version, effective_npm_version}
            if not tag.startswith("v") or tag[1:] not in allowed_versions:
                if effective_npm_version != version:
                    raise ValueError(
                        f"tag {tag!r} does not match VERSION ({version}) or npm/falsim/package.json ({effective_npm_version})"
                    )
                raise ValueError(f"tag {tag!r} does not match VERSION ({version})")
        elif ref_type == "branch":
            if ref_name.strip() != "main":
                raise ValueError(f"push snapshot builds only run on main, got {ref_name!r}")
            mode = "snapshot"
            tag = f"sha-{short_commit}"
            publish = True
        else:
            raise ValueError(f"unsupported push ref type: {ref_type!r}")
    elif event_name == "workflow_dispatch":
        mode = (input_mode or "snapshot").strip()
        if mode not in ("snapshot", "release"):
            raise ValueError(f"invalid workflow_dispatch mode: {mode!r}")
        publish = input_publish.strip().lower() == "true"
        if mode == "snapshot":
            default_tag = f"sha-{short_commit}"
        else:
            default_ver = version
            if effective_npm_version != version:
                try:
                    if semver_key(effective_npm_version) > semver_key(version):
                        default_ver = effective_npm_version
                except ValueError:
                    pass
            default_tag = f"v{default_ver}"
        tag = validate_tag(input_tag or default_tag, mode)
    else:
        raise ValueError(f"unsupported GitHub event: {event_name!r}")

    validate_tag(tag, mode)
    is_release = mode == "release"
    release_version = tag[1:] if (is_release and tag.startswith("v")) else version
    return {
        "mode": mode,
        "version": version,
        "npm_version": effective_npm_version,
        "release_version": release_version,
        "binary_release_tag": tag,
        "reused_binaries": "false",
        "reuse_snapshot_tag": "",
        "commit": commit,
        "short_commit": short_commit,
        "tag": tag,
        "publish": "true" if publish else "false",
        "build_native": "true",
        "build_debug": "true" if is_release else "false",
        "build_macos": "true" if is_release else "false",
        "run_npm": "true" if (is_release and publish) else "false",
        "publish_npm": "true" if (is_release and publish) else "false",
        "publish_cargo": "true" if event_name == "push" and ref_type == "tag" and tag == f"v{version}" else "false",
        "force_native_build": "true" if force_native_build else "false",
    }


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(1024 * 1024)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def atomic_write_text(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(content)
        tmp_path.replace(path)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise


def format_mib(size_bytes: int) -> str:
    return f"{size_bytes / (1024 * 1024):.1f} MiB"


def render_snapshot_notes(
    *,
    repo: str,
    tag: str,
    commit: str,
    short_commit: str,
    subject: str,
    asset_info: dict[str, dict[str, object]],
) -> str:
    lines = [
        f"Immutable Linux snapshot build for `main` commit `{commit}`.",
        "",
    ]
    if subject.strip():
        lines.extend([f"Commit subject: {subject.strip()}", ""])

    lines.extend(
        [
            "## Assets",
            "",
            "| Asset | Size | SHA-256 |",
            "| --- | ---: | --- |",
        ]
    )
    for name, meta in asset_info.items():
        size = int(meta["size"])  # type: ignore[arg-type] -- manifest metadata values are dynamically typed JSON scalars
        digest = str(meta["sha256"])
        lines.append(f"| `{name}` | {format_mib(size)} | `{digest}` |")

    lines.extend(
        [
            "",
            "## Download and verify (Linux x86_64)",
            "",
            "```sh",
            f'TAG="{tag}"',
            f'BASE="https://github.com/{repo}/releases/download/${{TAG}}"',
            'curl -fsSLO "${BASE}/SHA256SUMS"',
            'curl -fsSLO "${BASE}/falsim-linux-amd64"',
            'curl -fsSLO "${BASE}/vmlinux-linux-amd64"',
            'curl -fsSLO "${BASE}/initrd-linux-amd64"',
            "sha256sum -c --ignore-missing SHA256SUMS",
            "chmod 0755 falsim-linux-amd64",
            "```",
            "",
            "On Linux `aarch64`, download `falsim-linux-arm64`, `Image-linux-arm64`,",
            "and `initrd-linux-arm64` instead. Self-contained archives",
            "`falsim-x86_64-linux.tar.gz` and `falsim-aarch64-linux.tar.gz` also",
            "bundle static `mkfs.erofs`, `dump.erofs`, and `tar`. For offline",
            "`EbpfSpec::RustSource` compilation without `rustup`, unpack",
            "`falsim-bpf-toolchain-linux-amd64.tar.gz` (or `-arm64.tar.gz`) and",
            "point `FALSIM_BPF_TOOLCHAIN_DIR` at the extracted directory.",
            "",
            f"Nix store outputs for `{short_commit}` are also pushed to `https://falsim.cachix.org`.",
            "",
        ]
    )
    return "\n".join(lines)


def prepare_assets(
    *,
    mode: str,
    assets_dir: Path,
    tag: str,
    version: str,
    commit: str,
    repo: str,
    subject: str = "",
    notes_out: Path | None = None,
) -> list[Path]:
    commit = commit.strip().lower()
    if not SHA40_RE.fullmatch(commit):
        raise ValueError(f"expected 40-char hex commit SHA, got {commit!r}")
    short_commit = commit[:12]
    validate_tag(tag, mode)

    required = expected_assets(mode)
    missing = [name for name in required if not (assets_dir / name).is_file()]
    if missing:
        raise FileNotFoundError(f"missing required {mode} assets: {', '.join(missing)}")

    empty = [name for name in required if (assets_dir / name).stat().st_size == 0]
    if empty:
        raise ValueError(f"empty {mode} assets: {', '.join(empty)}")

    asset_info: dict[str, dict[str, object]] = {}
    sha_lines: list[str] = []
    for name in required:
        path = assets_dir / name
        digest = sha256_file(path)
        size = path.stat().st_size
        asset_info[name] = {"sha256": digest, "size": size}
        sha_lines.append(f"{digest}  {name}")

    sha_path = assets_dir / "SHA256SUMS"
    atomic_write_text(sha_path, "\n".join(sha_lines) + "\n")

    manifest = {
        "schema_version": SCHEMA_VERSION,
        "mode": mode,
        "tag": tag,
        "version": version.strip(),
        "commit": commit,
        "short_commit": short_commit,
        "assets": asset_info,
    }
    manifest_path = assets_dir / "manifest.json"
    atomic_write_text(manifest_path, json.dumps(manifest, indent=2) + "\n")

    upload_files = [assets_dir / name for name in required]
    upload_files.extend([sha_path, manifest_path])

    if mode == "release":
        checksums: dict[str, object] = {"releaseTag": tag}
        for name in NPM_ARCHIVE_ASSETS:
            checksums[name] = asset_info[name]["sha256"]
        checksums_path = assets_dir / "checksums.json"
        atomic_write_text(checksums_path, json.dumps(checksums, indent=2) + "\n")
        upload_files.append(checksums_path)

    if notes_out is not None:
        notes = render_snapshot_notes(
            repo=repo,
            tag=tag,
            commit=commit,
            short_commit=short_commit,
            subject=subject,
            asset_info=asset_info,
        )
        atomic_write_text(notes_out, notes)

    return upload_files


def _parse_iso8601(raw: str | None) -> dt.datetime | None:
    if not raw or not isinstance(raw, str):
        return None
    text = raw.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = dt.datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return None
    return parsed.astimezone(dt.timezone.utc)


def flatten_paginated_json(raw: str) -> list[dict]:
    if not raw.strip():
        return []
    data = json.loads(raw)
    if not isinstance(data, list):
        raise ValueError("expected JSON list from gh api --paginate --slurp")
    flat: list[dict] = []
    for item in data:
        if isinstance(item, list):
            flat.extend(elem for elem in item if isinstance(elem, dict))
        elif isinstance(item, dict):
            flat.append(item)
    return flat


def select_snapshots_to_prune(
    releases: Iterable[dict],
    *,
    current_tag: str,
    now: dt.datetime,
    keep_min: int = DEFAULT_KEEP_MIN,
    keep_days: int = DEFAULT_KEEP_DAYS,
) -> list[dict]:
    if keep_min < 1:
        raise ValueError("keep_min must be >= 1")
    if keep_days < 0:
        raise ValueError("keep_days must be >= 0")

    now_utc = now.astimezone(dt.timezone.utc)
    cutoff = now_utc - dt.timedelta(days=keep_days)

    candidates: list[tuple[dt.datetime, int, dict]] = []
    saw_current = False
    for rel in releases:
        if rel.get("draft") is not False:
            continue
        if rel.get("prerelease") is not True:
            continue
        tag = rel.get("tag_name")
        if not isinstance(tag, str) or not SHA_TAG_RE.fullmatch(tag):
            continue
        if tag == current_tag:
            saw_current = True
        ts = _parse_iso8601(rel.get("published_at")) or _parse_iso8601(rel.get("created_at"))
        if ts is None:
            continue
        rel_id = int(rel.get("id") or 0)
        candidates.append((ts, rel_id, rel))

    # Newest first; break timestamp ties by release id descending.
    candidates.sort(key=lambda item: (item[0], item[1]), reverse=True)

    # Reserve one slot for current_tag when it is a sha-* snapshot not yet
    # visible in the list endpoint.
    current_is_sha = bool(SHA_TAG_RE.fullmatch(current_tag))
    effective_keep_min = keep_min if (saw_current or not current_is_sha) else max(keep_min - 1, 0)

    to_prune: list[dict] = []
    for idx, (ts, _rel_id, rel) in enumerate(candidates):
        if rel.get("tag_name") == current_tag:
            continue
        if idx < effective_keep_min:
            continue
        if ts >= cutoff:
            continue
        to_prune.append(rel)
    return to_prune


def _is_not_found(res: CommandResult) -> bool:
    combined = f"{res.stdout}\n{res.stderr}".lower()
    return "http 404" in combined or "not found" in combined or "reference does not exist" in combined


def _run_checked(runner: Runner, argv: Sequence[str]) -> CommandResult:
    res = runner(argv)
    if res.returncode != 0:
        raise RuntimeError(
            f"command failed ({res.returncode}): {' '.join(argv)}\n"
            f"stdout: {res.stdout.strip()}\n"
            f"stderr: {res.stderr.strip()}"
        )
    return res


def list_repo_releases(repo: str, runner: Runner) -> list[dict]:
    res = _run_checked(
        runner,
        ["gh", "api", "--paginate", "--slurp", f"repos/{repo}/releases?per_page=100"],
    )
    return flatten_paginated_json(res.stdout)


def _upload_assets_parallel(
    *,
    repo: str,
    tag: str,
    upload_paths: Sequence[Path],
    runner: Runner,
    max_workers: int = 6,
) -> None:
    if not upload_paths:
        return
    workers = min(max_workers, len(upload_paths))

    def upload_one(path: Path) -> None:
        _run_checked(
            runner,
            [
                "gh",
                "release",
                "upload",
                tag,
                "--repo",
                repo,
                "--clobber",
                str(path),
            ],
        )

    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        futures = [pool.submit(upload_one, path) for path in upload_paths]
        for fut in futures:
            fut.result()


def publish_release(
    *,
    mode: str,
    repo: str,
    tag: str,
    version: str,
    commit: str,
    assets_dir: Path,
    notes_file: Path | None = None,
    prune: bool = True,
    keep_min: int = DEFAULT_KEEP_MIN,
    keep_days: int = DEFAULT_KEEP_DAYS,
    now: dt.datetime | None = None,
    runner: Runner = default_runner,
) -> dict[str, object]:
    commit = commit.strip().lower()
    if not SHA40_RE.fullmatch(commit):
        raise ValueError(f"expected 40-char hex commit SHA, got {commit!r}")
    short_commit = commit[:12]
    validate_tag(tag, mode)

    upload_names = list(expected_assets(mode)) + ["SHA256SUMS", "manifest.json"]
    if mode == "release":
        upload_names.append("checksums.json")

    upload_paths = [assets_dir / name for name in upload_names]
    missing = [p.name for p in upload_paths if not p.is_file() or p.stat().st_size == 0]
    if missing:
        raise FileNotFoundError(f"staged files missing or empty before publish: {', '.join(missing)}")

    if mode == "snapshot" and (notes_file is None or not notes_file.is_file()):
        raise FileNotFoundError("snapshot publish requires an existing --notes-file")

    # 1. Check whether a published (non-draft) release already exists for tag.
    view_res = runner(["gh", "api", f"repos/{repo}/releases/tags/{tag}"])
    already_published = False
    if view_res.returncode == 0:
        already_published = True
    elif not _is_not_found(view_res):
        raise RuntimeError(
            f"failed to query release {tag}: {view_res.stderr.strip() or view_res.stdout.strip()}"
        )

    action = ""
    deleted_drafts: list[int] = []
    if already_published:
        if mode == "snapshot":
            action = "skipped_existing"
            print(f"Snapshot release {tag} already exists; preserving immutable assets.")
        else:
            action = "updated_existing"
            _upload_assets_parallel(
                repo=repo,
                tag=tag,
                upload_paths=upload_paths,
                runner=runner,
            )
    else:
        # 2. Delete any stale draft release for this tag before creating a fresh one.
        existing = list_repo_releases(repo, runner)
        for rel in existing:
            if rel.get("draft") is True and rel.get("tag_name") == tag and rel.get("id"):
                rel_id = int(rel["id"])
                del_res = runner(["gh", "api", "-X", "DELETE", f"repos/{repo}/releases/{rel_id}"])
                if del_res.returncode == 0:
                    deleted_drafts.append(rel_id)
                elif not _is_not_found(del_res):
                    raise RuntimeError(
                        f"failed to delete stale draft {rel_id}: {del_res.stderr.strip()}"
                    )

        # 3. Create an invisible draft release, upload all assets in parallel,
        #    then flip --draft=false atomically only after every upload succeeds.
        create_cmd = [
            "gh",
            "release",
            "create",
            tag,
            "--repo",
            repo,
            "--draft",
            "--target",
            commit,
        ]
        if mode == "snapshot":
            assert notes_file is not None
            create_cmd.extend(
                [
                    "--prerelease",
                    "--latest=false",
                    "--title",
                    f"Falsim main ({short_commit})",
                    "--notes-file",
                    str(notes_file),
                ]
            )
        else:
            create_cmd.extend(
                [
                    "--title",
                    f"Falsim v{version.strip()}",
                    "--generate-notes",
                ]
            )
        _run_checked(runner, create_cmd)
        _upload_assets_parallel(
            repo=repo,
            tag=tag,
            upload_paths=upload_paths,
            runner=runner,
        )

        edit_cmd = ["gh", "release", "edit", tag, "--repo", repo, "--draft=false"]
        if mode == "snapshot":
            edit_cmd.extend(["--prerelease", "--latest=false"])
        _run_checked(runner, edit_cmd)
        action = "published"

    pruned_tags: list[str] = []
    if mode == "snapshot" and prune:
        all_releases = list_repo_releases(repo, runner)
        stale = select_snapshots_to_prune(
            all_releases,
            current_tag=tag,
            now=now or dt.datetime.now(dt.timezone.utc),
            keep_min=keep_min,
            keep_days=keep_days,
        )
        for rel in stale:
            rel_id = rel.get("id")
            stale_tag = rel.get("tag_name")
            if not rel_id or not stale_tag:
                continue
            del_rel = runner(["gh", "api", "-X", "DELETE", f"repos/{repo}/releases/{rel_id}"])
            if del_rel.returncode != 0 and not _is_not_found(del_rel):
                print(
                    f"warning: failed to delete old snapshot release {stale_tag} (id {rel_id}): "
                    f"{del_rel.stderr.strip()}",
                    file=sys.stderr,
                )
                continue
            del_tag = runner(
                ["gh", "api", "-X", "DELETE", f"repos/{repo}/git/refs/tags/{stale_tag}"]
            )
            if del_tag.returncode != 0 and not _is_not_found(del_tag):
                print(
                    f"warning: failed to delete old snapshot tag {stale_tag}: "
                    f"{del_tag.stderr.strip()}",
                    file=sys.stderr,
                )
            pruned_tags.append(str(stale_tag))

    return {
        "action": action,
        "tag": tag,
        "deleted_drafts": deleted_drafts,
        "pruned_tags": pruned_tags,
    }


def is_native_path(rel_path: str) -> bool:
    normalized = rel_path.strip().lstrip("./")
    if normalized in NATIVE_PATH_EXACT:
        return True
    return any(normalized.startswith(prefix) for prefix in NATIVE_PATH_PREFIXES)


def _is_version_bump_candidate(rel_path: str) -> bool:
    return (
        rel_path == "VERSION"
        or rel_path in VERSION_BUMP_CARGO_TOMLS
        or rel_path in VERSION_BUMP_CARGO_LOCKS
        or bool(CRATE_CARGO_TOML_RE.fullmatch(rel_path))
    )


def _apply_version_bump_transform(
    rel_path: str, old_text: str, old_version: str, new_version: str
) -> str | None:
    if not old_version or not new_version:
        return None
    if rel_path == "VERSION":
        return f"{new_version}\n" if old_text.endswith("\n") else new_version
    escaped_old = re.escape(old_version)
    transformed = old_text
    if rel_path in VERSION_BUMP_CARGO_TOMLS:
        transformed, count = re.subn(
            rf'^version = "{escaped_old}"',
            f'version = "{new_version}"',
            transformed,
            count=1,
            flags=re.MULTILINE,
        )
        if count != 1:
            return None
    if CRATE_CARGO_TOML_RE.fullmatch(rel_path):
        transformed = re.sub(
            rf'(falsim-[a-z0-9-]+\s*=\s*\{{\s*version\s*=\s*"){escaped_old}(")',
            rf"\g<1>{new_version}\g<2>",
            transformed,
        )
        return transformed
    if rel_path in VERSION_BUMP_CARGO_TOMLS:
        return transformed
    if rel_path in VERSION_BUMP_CARGO_LOCKS:
        return re.sub(
            rf'(^name = "falsim(?:-[a-z0-9-]+)?"\nversion = "){escaped_old}(")',
            rf"\g<1>{new_version}\g<2>",
            transformed,
            flags=re.MULTILINE,
        )
    return None


def _git_show_text(ref: str, rel_path: str, runner: Runner) -> str | None:
    res = runner(["git", "show", f"{ref}:{rel_path}"])
    if res.returncode != 0:
        return None
    return res.stdout


def is_version_only_manifest_diff(
    *,
    base_ref: str,
    head_ref: str,
    rel_path: str,
    old_version: str,
    new_version: str,
    runner: Runner,
) -> bool:
    if not _is_version_bump_candidate(rel_path):
        return False
    old_text = _git_show_text(base_ref, rel_path, runner)
    new_text = _git_show_text(head_ref, rel_path, runner)
    if old_text is None or new_text is None:
        return False
    if rel_path == "VERSION":
        return old_text.strip() == old_version and new_text.strip() == new_version
    expected = _apply_version_bump_transform(rel_path, old_text, old_version, new_version)
    return expected is not None and expected == new_text


def has_full_native_assets(release: dict) -> bool:
    assets_raw = release.get("assets")
    if not isinstance(assets_raw, list):
        return False
    asset_sizes = {
        str(asset.get("name")): int(asset.get("size") or 0)
        for asset in assets_raw
        if isinstance(asset, dict) and isinstance(asset.get("name"), str)
    }
    required = ("checksums.json", *NPM_ARCHIVE_ASSETS)
    return all(asset_sizes.get(name, 0) > 0 for name in required)


def select_latest_native_release(
    releases: Iterable[dict],
    *,
    current_tag: str,
) -> dict | None:
    current_key = None
    if current_tag.startswith("v"):
        try:
            current_key = semver_key(current_tag[1:])
        except ValueError:
            current_key = None

    candidates: list[tuple[tuple, dt.datetime, int, dict]] = []
    for rel in releases:
        if rel.get("draft") is not False:
            continue
        if rel.get("prerelease") is not False:
            continue
        tag = rel.get("tag_name")
        if not isinstance(tag, str) or not VERSION_TAG_RE.match(tag):
            continue
        if tag == current_tag:
            continue
        try:
            tag_key = semver_key(tag[1:])
        except ValueError:
            continue
        if current_key is not None and tag_key >= current_key:
            continue
        if not has_full_native_assets(rel):
            continue
        ts = _parse_iso8601(rel.get("published_at")) or _parse_iso8601(rel.get("created_at"))
        sort_ts = ts or dt.datetime(1970, 1, 1, tzinfo=dt.timezone.utc)
        rel_id = int(rel.get("id") or 0)
        candidates.append((tag_key, sort_ts, rel_id, rel))

    if not candidates:
        return None
    candidates.sort(key=lambda item: (item[0], item[1], item[2]), reverse=True)
    return candidates[0][3]


def find_native_changes_between(
    *,
    base_tag: str,
    head_ref: str = "HEAD",
    runner: Runner = default_runner,
) -> list[str]:
    tag = validate_binary_release_tag(base_tag)
    base_ref = f"refs/tags/{tag}"
    verify_res = runner(["git", "rev-parse", "--verify", "--quiet", f"{base_ref}^{{commit}}"])
    if verify_res.returncode != 0:
        raise RuntimeError(f"base release tag {tag!r} is not present in local git refs")

    diff_res = _run_checked(
        runner,
        [
            "git",
            "-c",
            "core.quotePath=false",
            "diff",
            "--name-only",
            "--no-renames",
            "-z",
            base_ref,
            head_ref,
            "--",
        ],
    )
    changed = [p for p in diff_res.stdout.split("\0") if p]

    old_ver_raw = _git_show_text(base_ref, "VERSION", runner)
    new_ver_raw = _git_show_text(head_ref, "VERSION", runner)
    old_version = old_ver_raw.strip() if old_ver_raw else ""
    new_version = new_ver_raw.strip() if new_ver_raw else ""

    native_changes: list[str] = []
    for path in sorted(set(changed)):
        if not is_native_path(path):
            continue
        if (
            old_version
            and new_version
            and is_version_only_manifest_diff(
                base_ref=base_ref,
                head_ref=head_ref,
                rel_path=path,
                old_version=old_version,
                new_version=new_version,
                runner=runner,
            )
        ):
            continue
        native_changes.append(path)
    return native_changes


def resolve_binary_reuse(
    plan: dict[str, str],
    *,
    repo: str,
    head_ref: str = "HEAD",
    runner: Runner = default_runner,
) -> tuple[dict[str, str], str]:
    """Updates a release plan in place when HEAD has no native changes since the
    latest published full native release. Always fails closed to full builds."""
    updated = dict(plan)
    if updated.get("mode") != "release":
        return updated, "snapshot mode always builds Linux binaries"
    if updated.get("force_native_build") == "true":
        return updated, "force_native_build requested; building native binaries"

    try:
        releases = list_repo_releases(repo, runner)
    except Exception as exc:
        return updated, f"could not query prior releases ({exc}); building native binaries"

    prev = select_latest_native_release(releases, current_tag=updated["tag"])
    if prev is None:
        return updated, "no previous published native release found; building native binaries"

    prev_tag = str(prev["tag_name"])
    base_ref = f"refs/tags/{prev_tag}"
    verify_res = runner(["git", "rev-parse", "--verify", "--quiet", f"{base_ref}^{{commit}}"])
    if verify_res.returncode != 0:
        fetch_res = runner(
            ["git", "fetch", "--depth=1", "--no-tags", "origin", f"{base_ref}:{base_ref}"]
        )
        if fetch_res.returncode != 0:
            return (
                updated,
                f"could not fetch base release tag {prev_tag}; building native binaries",
            )

    try:
        native_changes = find_native_changes_between(
            base_tag=prev_tag,
            head_ref=head_ref,
            runner=runner,
        )
    except Exception as exc:
        return (
            updated,
            f"could not diff against {prev_tag} ({exc}); building native binaries",
        )

    if native_changes:
        preview = ", ".join(native_changes[:10])
        if len(native_changes) > 10:
            preview = f"{preview} (+{len(native_changes) - 10} more)"
        return (
            updated,
            f"native/protocol files changed since {prev_tag} ({preview}); building native binaries",
        )

    updated["build_native"] = "false"
    updated["build_debug"] = "false"
    updated["build_macos"] = "false"
    updated["reused_binaries"] = "true"
    updated["binary_release_tag"] = prev_tag
    updated["run_npm"] = "true"
    return updated, f"no native/protocol changes since {prev_tag}; reusing {prev_tag} binaries"


def render_reused_release_notes(
    *,
    repo: str,
    tag: str,
    binary_release_tag: str,
    npm_version: str,
    commit: str,
) -> str:
    return "\n".join(
        [
            f"TypeScript SDK and Web UI release for commit `{commit}` (`falsim@{npm_version}` on npm).",
            "",
            f"Native binaries are unchanged from [`{binary_release_tag}`](https://github.com/{repo}/releases/tag/{binary_release_tag}).",
            f"`npx falsim` and `npm` installs automatically download and verify the `{binary_release_tag}` platform archives via `checksums.json`.",
            "",
        ]
    )


def publish_reused_release(
    *,
    repo: str,
    tag: str,
    version: str,
    npm_version: str,
    binary_release_tag: str,
    commit: str,
    assets_dir: Path,
    runner: Runner = default_runner,
) -> dict[str, object]:
    commit = commit.strip().lower()
    if not SHA40_RE.fullmatch(commit):
        raise ValueError(f"expected 40-char hex commit SHA, got {commit!r}")
    short_commit = commit[:12]
    validate_tag(tag, "release")
    base_tag = validate_binary_release_tag(binary_release_tag)

    assets_dir.mkdir(parents=True, exist_ok=True)
    checksums_path = assets_dir / "checksums.json"
    checksums = fetch_npm_checksums(
        repo=repo,
        binary_release_tag=base_tag,
        output_path=checksums_path,
        runner=runner,
    )

    manifest = {
        "schema_version": SCHEMA_VERSION,
        "mode": "release",
        "tag": tag,
        "version": version.strip(),
        "npm_version": npm_version.strip(),
        "binary_release_tag": base_tag,
        "reused_binaries": True,
        "commit": commit,
        "short_commit": short_commit,
        "assets": {
            name: {"sha256": checksums[name]} for name in NPM_ARCHIVE_ASSETS
        },
    }
    manifest_path = assets_dir / "manifest.json"
    atomic_write_text(manifest_path, json.dumps(manifest, indent=2) + "\n")

    notes = render_reused_release_notes(
        repo=repo,
        tag=tag,
        binary_release_tag=base_tag,
        npm_version=npm_version.strip(),
        commit=commit,
    )
    notes_path = assets_dir / "reused-release-notes.md"
    atomic_write_text(notes_path, notes)

    upload_paths = [checksums_path, manifest_path]
    view_res = runner(["gh", "api", f"repos/{repo}/releases/tags/{tag}"])
    already_published = False
    if view_res.returncode == 0:
        already_published = True
    elif not _is_not_found(view_res):
        raise RuntimeError(
            f"failed to query release {tag}: {view_res.stderr.strip() or view_res.stdout.strip()}"
        )

    deleted_drafts: list[int] = []
    if already_published:
        action = "updated_existing"
        _run_checked(
            runner,
            [
                "gh",
                "release",
                "upload",
                tag,
                "--repo",
                repo,
                "--clobber",
                *[str(p) for p in upload_paths],
            ],
        )
    else:
        existing = list_repo_releases(repo, runner)
        for rel in existing:
            if rel.get("draft") is True and rel.get("tag_name") == tag and rel.get("id"):
                rel_id = int(rel["id"])
                del_res = runner(["gh", "api", "-X", "DELETE", f"repos/{repo}/releases/{rel_id}"])
                if del_res.returncode == 0:
                    deleted_drafts.append(rel_id)
                elif not _is_not_found(del_res):
                    raise RuntimeError(
                        f"failed to delete stale draft {rel_id}: {del_res.stderr.strip()}"
                    )

        display_ver = tag[1:] if tag.startswith("v") else tag
        create_cmd = [
            "gh",
            "release",
            "create",
            tag,
            "--repo",
            repo,
            "--draft",
            "--latest=false",
            "--target",
            commit,
            "--title",
            f"Falsim v{display_ver}",
            "--notes-file",
            str(notes_path),
            *[str(p) for p in upload_paths],
        ]
        _run_checked(runner, create_cmd)
        _run_checked(
            runner,
            ["gh", "release", "edit", tag, "--repo", repo, "--draft=false", "--latest=false"],
        )
        action = "published_reused"

    return {
        "action": action,
        "tag": tag,
        "binary_release_tag": base_tag,
        "deleted_drafts": deleted_drafts,
    }


def fetch_npm_checksums(
    *,
    repo: str,
    binary_release_tag: str,
    output_path: Path,
    runner: Runner = default_runner,
) -> dict[str, str]:
    tag = validate_binary_release_tag(binary_release_tag)
    rel_res = _run_checked(runner, ["gh", "api", f"repos/{repo}/releases/tags/{tag}"])
    try:
        release = json.loads(rel_res.stdout)
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"invalid JSON from GitHub release lookup for {tag}: {exc}") from exc
    if not isinstance(release, dict):
        raise RuntimeError(f"expected JSON object from GitHub release lookup for {tag}")
    if release.get("draft") is not False:
        raise RuntimeError(f"cannot reuse draft release {tag} for npm publishing")
    if release.get("prerelease") is not False:
        raise RuntimeError(f"cannot reuse prerelease {tag} for npm publishing")

    assets_raw = release.get("assets")
    if not isinstance(assets_raw, list):
        raise RuntimeError(f"GitHub release {tag} has no assets list")
    asset_sizes = {
        str(asset.get("name")): int(asset.get("size") or 0)
        for asset in assets_raw
        if isinstance(asset, dict) and isinstance(asset.get("name"), str)
    }
    required_remote = ("checksums.json", *NPM_ARCHIVE_ASSETS)
    missing = [name for name in required_remote if asset_sizes.get(name, 0) <= 0]
    if missing:
        raise RuntimeError(
            f"GitHub release {tag} is missing required non-empty assets: {', '.join(missing)}"
        )

    with tempfile.TemporaryDirectory(prefix="falsim-npm-checksums-") as tmp_dir:
        staged_download = Path(tmp_dir) / "checksums.json"
        _run_checked(
            runner,
            [
                "gh",
                "release",
                "download",
                tag,
                "--repo",
                repo,
                "--pattern",
                "checksums.json",
                "--output",
                str(staged_download),
            ],
        )
        try:
            downloaded = json.loads(staged_download.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise RuntimeError(f"failed to parse downloaded checksums.json from {tag}: {exc}") from exc

    if not isinstance(downloaded, dict):
        raise RuntimeError(f"downloaded checksums.json from {tag} must be a JSON object")

    embedded_tag = downloaded.get("releaseTag")
    if embedded_tag is not None:
        if not isinstance(embedded_tag, str) or embedded_tag.strip() != tag:
            raise RuntimeError(
                f"downloaded checksums.json from {tag} has mismatched releaseTag {embedded_tag!r}"
            )

    staged: dict[str, str] = {"releaseTag": tag}
    for name in NPM_ARCHIVE_ASSETS:
        digest = downloaded.get(name)
        if not isinstance(digest, str) or not SHA64_RE.fullmatch(digest):
            raise RuntimeError(
                f"downloaded checksums.json from {tag} has invalid SHA-256 for {name}: {digest!r}"
            )
        staged[name] = digest

    atomic_write_text(output_path, json.dumps(staged, indent=2) + "\n")
    return staged


def resolve_snapshot_reuse(
    plan: dict[str, str],
    *,
    repo: str,
    runner: Runner = default_runner,
) -> tuple[dict[str, str], str]:
    """Check whether an immutable sha-<short12> snapshot already published all Linux assets."""
    if plan.get("mode") != "release" or plan.get("build_native") != "true":
        return dict(plan), "not a full native release"
    if plan.get("force_native_build") == "true":
        return dict(plan), "force_native_build=true; skipping snapshot reuse"

    short_commit = plan.get("short_commit", "").strip().lower()
    if len(short_commit) != 12:
        return dict(plan), "missing short commit; building Linux assets"
    snap_tag = f"sha-{short_commit}"

    res = runner(["gh", "api", f"repos/{repo}/releases/tags/{snap_tag}"])
    if res.returncode != 0:
        if _is_not_found(res):
            return dict(plan), f"snapshot {snap_tag} is not published yet; building Linux assets"
        return (
            dict(plan),
            f"could not query snapshot {snap_tag} ({res.stderr.strip() or res.stdout.strip()}); building Linux assets",
        )
    try:
        release = json.loads(res.stdout)
    except json.JSONDecodeError:
        return dict(plan), f"invalid JSON when querying snapshot {snap_tag}; building Linux assets"
    if not isinstance(release, dict) or release.get("draft") is not False:
        return dict(plan), f"snapshot {snap_tag} is a draft or malformed; building Linux assets"

    assets_raw = release.get("assets")
    if not isinstance(assets_raw, list):
        return dict(plan), f"snapshot {snap_tag} has no assets list; building Linux assets"
    asset_sizes = {
        str(asset.get("name")): int(asset.get("size") or 0)
        for asset in assets_raw
        if isinstance(asset, dict) and isinstance(asset.get("name"), str)
    }
    required = (*SNAPSHOT_ASSETS, "SHA256SUMS", "manifest.json")
    missing = [name for name in required if asset_sizes.get(name, 0) <= 0]
    if missing:
        return (
            dict(plan),
            f"snapshot {snap_tag} is missing assets ({', '.join(missing)}); building Linux assets",
        )

    updated = dict(plan)
    updated["reuse_snapshot_tag"] = snap_tag
    return updated, f"reusing verified Linux snapshot assets from {snap_tag}"


def _parse_sha256sums(text: str) -> dict[str, str]:
    digests: dict[str, str] = {}
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        parts = stripped.split(None, 1)
        if len(parts) != 2:
            raise RuntimeError(f"malformed SHA256SUMS line: {line!r}")
        digest, name = parts[0].lower(), parts[1].lstrip("*")
        if not SHA64_RE.fullmatch(digest):
            raise RuntimeError(f"invalid SHA-256 digest in SHA256SUMS for {name!r}: {digest!r}")
        digests[name] = digest
    return digests


def fetch_snapshot_assets(
    *,
    repo: str,
    snapshot_tag: str,
    commit: str,
    assets: Sequence[str],
    out_dir: Path,
    runner: Runner = default_runner,
    max_workers: int = 4,
) -> list[Path]:
    """Download and verify Linux assets from a published sha-<short12> snapshot."""
    commit = commit.strip().lower()
    if not SHA40_RE.fullmatch(commit):
        raise ValueError(f"expected 40-char hex commit SHA, got {commit!r}")
    expected_tag = f"sha-{commit[:12]}"
    tag = validate_tag(snapshot_tag, "snapshot")
    if tag != expected_tag:
        raise ValueError(f"snapshot tag {tag!r} does not match commit {commit} (expected {expected_tag!r})")
    if not assets:
        raise ValueError("at least one asset name must be requested")

    allowed = frozenset(SNAPSHOT_ASSETS)
    requested: list[str] = []
    for name in assets:
        if name not in allowed:
            raise ValueError(f"unsupported snapshot asset: {name!r}")
        if name not in requested:
            requested.append(name)

    with tempfile.TemporaryDirectory(prefix="falsim-snapshot-fetch-") as tmp_dir:
        stage_dir = Path(tmp_dir)
        to_download = ["manifest.json", "SHA256SUMS", *requested]

        def download_one(asset_name: str) -> None:
            _run_checked(
                runner,
                [
                    "gh",
                    "release",
                    "download",
                    tag,
                    "--repo",
                    repo,
                    "--pattern",
                    asset_name,
                    "--output",
                    str(stage_dir / asset_name),
                ],
            )

        workers = min(max_workers, len(to_download))
        with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
            futures = [pool.submit(download_one, name) for name in to_download]
            for fut in futures:
                fut.result()

        try:
            manifest = json.loads((stage_dir / "manifest.json").read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise RuntimeError(f"failed to parse snapshot manifest.json from {tag}: {exc}") from exc
        if not isinstance(manifest, dict):
            raise RuntimeError(f"snapshot manifest.json from {tag} must be a JSON object")
        if str(manifest.get("commit", "")).strip().lower() != commit:
            raise RuntimeError(
                f"snapshot {tag} manifest commit mismatch: got {manifest.get('commit')!r}, expected {commit!r}"
            )
        if str(manifest.get("tag", "")).strip() != tag:
            raise RuntimeError(
                f"snapshot {tag} manifest tag mismatch: got {manifest.get('tag')!r}, expected {tag!r}"
            )
        manifest_assets = manifest.get("assets")
        if not isinstance(manifest_assets, dict):
            raise RuntimeError(f"snapshot {tag} manifest.json missing assets map")

        sha_map = _parse_sha256sums((stage_dir / "SHA256SUMS").read_text(encoding="utf-8"))

        for name in requested:
            meta = manifest_assets.get(name)
            if not isinstance(meta, dict):
                raise RuntimeError(f"snapshot {tag} manifest.json missing asset {name!r}")
            expected_sha = str(meta.get("sha256", "")).strip().lower()
            expected_size = int(meta.get("size") or 0)
            if not SHA64_RE.fullmatch(expected_sha) or expected_size <= 0:
                raise RuntimeError(f"snapshot {tag} manifest.json has invalid metadata for {name!r}")
            sums_sha = sha_map.get(name)
            if sums_sha != expected_sha:
                raise RuntimeError(
                    f"snapshot {tag} SHA256SUMS mismatch for {name!r}: {sums_sha!r} vs {expected_sha!r}"
                )
            staged_path = stage_dir / name
            if not staged_path.is_file():
                raise RuntimeError(f"snapshot {tag} download missing file {name!r}")
            actual_size = staged_path.stat().st_size
            if actual_size != expected_size:
                raise RuntimeError(
                    f"snapshot {tag} size mismatch for {name!r}: got {actual_size}, expected {expected_size}"
                )
            actual_sha = sha256_file(staged_path)
            if actual_sha != expected_sha:
                raise RuntimeError(
                    f"snapshot {tag} SHA-256 mismatch for {name!r}: got {actual_sha}, expected {expected_sha}"
                )

        # Stage-then-commit into out_dir only after every asset passes verification.
        out_dir.mkdir(parents=True, exist_ok=True)
        committed: list[Path] = []
        for name in requested:
            dst = out_dir / name
            tmp_dst = out_dir / f".{name}.tmp.{os.getpid()}"
            try:
                shutil.copyfile(stage_dir / name, tmp_dst)
                if name in ("falsim-linux-amd64", "falsim-linux-arm64"):
                    tmp_dst.chmod(0o755)
                tmp_dst.replace(dst)
            except Exception:
                tmp_dst.unlink(missing_ok=True)
                raise
            committed.append(dst)
        return committed


def _cmd_plan(args: argparse.Namespace) -> int:
    version = Path(args.version_file).read_text(encoding="utf-8").strip()
    npm_version = ""
    if args.npm_package_json:
        npm_pkg = json.loads(Path(args.npm_package_json).read_text(encoding="utf-8"))
        npm_version = str(npm_pkg.get("version") or "").strip()
    plan = compute_plan(
        event_name=args.event_name,
        ref_type=args.ref_type,
        ref_name=args.ref_name,
        sha=args.sha,
        version=version,
        npm_version=npm_version,
        input_mode=args.input_mode,
        input_publish=args.input_publish,
        input_tag=args.input_tag,
        input_force_native_build=args.input_force_native_build,
    )
    if plan["mode"] == "release" and args.repo:
        plan, reason = resolve_binary_reuse(plan, repo=args.repo, head_ref=args.head_ref)
        print(f"binary_reuse_reason={reason}", file=sys.stderr)
        if plan.get("build_native") == "true":
            plan, snap_reason = resolve_snapshot_reuse(plan, repo=args.repo)
            print(f"snapshot_reuse_reason={snap_reason}", file=sys.stderr)
    if args.github_output:
        out_path = Path(args.github_output)
        with out_path.open("a", encoding="utf-8", newline="\n") as fh:
            for key, value in plan.items():
                fh.write(f"{key}={value}\n")
    for key, value in plan.items():
        print(f"{key}={value}")
    return 0


def _cmd_fetch_snapshot_assets(args: argparse.Namespace) -> int:
    committed = fetch_snapshot_assets(
        repo=args.repo,
        snapshot_tag=args.snapshot_tag,
        commit=args.commit,
        assets=args.asset,
        out_dir=Path(args.out_dir),
    )
    print(f"Verified and staged {len(committed)} snapshot asset(s) from {args.snapshot_tag} -> {args.out_dir}")
    return 0


def _cmd_publish_reused(args: argparse.Namespace) -> int:
    result = publish_reused_release(
        repo=args.repo,
        tag=args.tag,
        version=args.version,
        npm_version=args.npm_version,
        binary_release_tag=args.binary_release_tag,
        commit=args.commit,
        assets_dir=Path(args.assets_dir),
    )
    print(json.dumps(result, indent=2))
    return 0


def _cmd_fetch_npm_checksums(args: argparse.Namespace) -> int:
    staged = fetch_npm_checksums(
        repo=args.repo,
        binary_release_tag=args.binary_release_tag,
        output_path=Path(args.output),
    )
    print(f"Staged verified checksums for {staged['releaseTag']} -> {args.output}")
    return 0


def _cmd_prepare(args: argparse.Namespace) -> int:
    files = prepare_assets(
        mode=args.mode,
        assets_dir=Path(args.assets_dir),
        tag=args.tag,
        version=args.version,
        commit=args.commit,
        repo=args.repo,
        subject=args.subject,
        notes_out=Path(args.notes_out) if args.notes_out else None,
    )
    sha_text = (Path(args.assets_dir) / "SHA256SUMS").read_text(encoding="utf-8")
    print(sha_text, end="")
    print(f"Prepared {len(files)} upload file(s) for {args.mode} {args.tag}.")
    return 0


def _cmd_publish(args: argparse.Namespace) -> int:
    result = publish_release(
        mode=args.mode,
        repo=args.repo,
        tag=args.tag,
        version=args.version,
        commit=args.commit,
        assets_dir=Path(args.assets_dir),
        notes_file=Path(args.notes_file) if args.notes_file else None,
        prune=not args.no_prune,
        keep_min=args.keep_min,
        keep_days=args.keep_days,
    )
    print(json.dumps(result, indent=2))
    return 0


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(description=__doc__)
    sub = ap.add_subparsers(dest="command", required=True)

    p_plan = sub.add_parser("plan", help="Validate inputs and emit workflow outputs")
    p_plan.add_argument("--event-name", required=True)
    p_plan.add_argument("--ref-type", default="")
    p_plan.add_argument("--ref-name", default="")
    p_plan.add_argument("--sha", required=True)
    p_plan.add_argument("--version-file", default="VERSION")
    p_plan.add_argument("--npm-package-json", default="npm/falsim/package.json")
    p_plan.add_argument("--repo", default="")
    p_plan.add_argument("--head-ref", default="HEAD")
    p_plan.add_argument("--input-mode", default="")
    p_plan.add_argument("--input-publish", default="")
    p_plan.add_argument("--input-tag", default="")
    p_plan.add_argument("--input-force-native-build", default="")
    p_plan.add_argument("--github-output", default="")
    p_plan.set_defaults(func=_cmd_plan)

    p_pub_reused = sub.add_parser(
        "publish-reused",
        help="Publish a lightweight GitHub Release pointing to a previous native release",
    )
    p_pub_reused.add_argument("--repo", required=True)
    p_pub_reused.add_argument("--tag", required=True)
    p_pub_reused.add_argument("--version", required=True)
    p_pub_reused.add_argument("--npm-version", required=True)
    p_pub_reused.add_argument("--binary-release-tag", required=True)
    p_pub_reused.add_argument("--commit", required=True)
    p_pub_reused.add_argument("--assets-dir", required=True)
    p_pub_reused.set_defaults(func=_cmd_publish_reused)

    p_npm_chk = sub.add_parser(
        "fetch-npm-checksums",
        help="Fetch and verify checksums.json from an existing v* GitHub Release",
    )
    p_npm_chk.add_argument("--repo", required=True)
    p_npm_chk.add_argument("--binary-release-tag", required=True)
    p_npm_chk.add_argument("--output", required=True)
    p_npm_chk.set_defaults(func=_cmd_fetch_npm_checksums)

    p_snap_fetch = sub.add_parser(
        "fetch-snapshot-assets",
        help="Fetch and SHA-256 verify Linux assets from an existing sha-<12> snapshot release",
    )
    p_snap_fetch.add_argument("--repo", required=True)
    p_snap_fetch.add_argument("--snapshot-tag", required=True)
    p_snap_fetch.add_argument("--commit", required=True)
    p_snap_fetch.add_argument("--out-dir", required=True)
    p_snap_fetch.add_argument("--asset", action="append", required=True)
    p_snap_fetch.set_defaults(func=_cmd_fetch_snapshot_assets)

    p_prep = sub.add_parser("prepare", help="Verify assets and generate SHA256SUMS/manifest.json")
    p_prep.add_argument("--mode", choices=("snapshot", "release"), required=True)
    p_prep.add_argument("--assets-dir", required=True)
    p_prep.add_argument("--tag", required=True)
    p_prep.add_argument("--version", required=True)
    p_prep.add_argument("--commit", required=True)
    p_prep.add_argument("--repo", required=True)
    p_prep.add_argument("--subject", default="")
    p_prep.add_argument("--notes-out", default="")
    p_prep.set_defaults(func=_cmd_prepare)

    p_pub = sub.add_parser("publish", help="Atomically publish GitHub Release and prune snapshots")
    p_pub.add_argument("--mode", choices=("snapshot", "release"), required=True)
    p_pub.add_argument("--repo", required=True)
    p_pub.add_argument("--tag", required=True)
    p_pub.add_argument("--version", required=True)
    p_pub.add_argument("--commit", required=True)
    p_pub.add_argument("--assets-dir", required=True)
    p_pub.add_argument("--notes-file", default="")
    p_pub.add_argument("--no-prune", action="store_true")
    p_pub.add_argument("--keep-min", type=int, default=DEFAULT_KEEP_MIN)
    p_pub.add_argument("--keep-days", type=int, default=DEFAULT_KEEP_DAYS)
    p_pub.set_defaults(func=_cmd_publish)

    return ap


def main(argv: Sequence[str] | None = None) -> int:
    ap = build_parser()
    args = ap.parse_args(argv)
    try:
        return args.func(args)
    except Exception as exc:
        print(f"publish_release: error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
