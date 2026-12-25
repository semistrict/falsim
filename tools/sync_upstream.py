#!/usr/bin/env python3
"""Pull commits from upstream fzakaria/rewindvm into Falsim.

Fetches commits, strips any non-open-source or Falsim-owned packaging paths,
translates file paths and identifiers to Falsim's layout while preserving
checkpoint-rollback verbs and Antithesis symbols, and applies each commit via
`git am --3way` with a `Synced-From: <sha>` trailer. The translated files a
patch starts from are stored as Git blobs, so a commit that touches code
Falsim changed too merges like any other, with conflict markers where needed.

The first syncs came from the semistrict/rewindvm fork, which Falsim replaced
and which is archived. Pass `--url` to read it.

Examples:
    # Preview new commits since the last synced commit:
    python3 tools/sync_upstream.py --dry-run

    # Pull all new commits from upstream main onto the current branch:
    python3 tools/sync_upstream.py

    # Pull a specific branch or commit range:
    python3 tools/sync_upstream.py --branch feat-xyz
    python3 tools/sync_upstream.py --commits abc1234..def5678
    python3 tools/sync_upstream.py --commit abc1234

    # Export translated patches without applying them:
    python3 tools/sync_upstream.py --write-patches /tmp/falsim-sync-patches
"""

from __future__ import annotations

import argparse
import os
import re
import shutil
import subprocess
import sys
import tempfile
from collections.abc import Callable
from dataclasses import dataclass
from functools import partial
from pathlib import Path

DEFAULT_URL = "https://github.com/fzakaria/rewindvm.git"
DEFAULT_BRANCH = "main"
# Last upstream commit merged into the fork that Falsim started from.
DEFAULT_FORK_BASE = "32f6f8b3"

INDEX_RE = re.compile(r"^index ([0-9a-f]+)\.\.([0-9a-f]+)( [0-7]+)?$")
SYNCED_FROM_RE = re.compile(r"^Synced-From:\s*([0-9a-fA-F]{7,40})\s*$", re.MULTILINE)

# Proprietary / commercial desktop-app / marketing-site paths that must NEVER
# enter Falsim. Matched against the pre-translation upstream path.
EXCLUDED_PREFIXES: tuple[str, ...] = (
    "crates/rewind-app/",
    "macos/",
    "site/",
    "docs/img/",
    "docs/notes/",
    "docs/templates/",
)

EXCLUDED_EXACT: frozenset[str] = frozenset(
    {
        ".github/workflows/pages.yml",
        "nix/app.nix",
        "nix/app-desktop.nix",
        "nix/app-launcher.sh",
        "nix/app-portable.nix",
        "nix/app-release.nix",
        "nix/app-release-flake.nix",
        "nix/license.nix",
        "nix/web.nix",
        "nix/site.nix",
        "nix/serve.nix",
        "nix/effects.nix",
        "tools/build-macos-app.sh",
        "tools/check-viewer-firefox.py",
        "tools/make-macos-icon.swift",
        "tools/md2html.py",
        "tools/record-tutorials.py",
        "tools/serve-site.py",
        "tools/serve-viewer-replay.py",
        "tools/test-macos-app.py",
        "tools/test_install.py",
        "tools/test_md2html.py",
    }
)

# Falsim-owned or generated files that should not be blindly overwritten by
# upstream diffs unless the user explicitly opts in with --include-packaging.
PACKAGING_PROTECTED: frozenset[str] = frozenset(
    {
        "LICENSE",
        "VERSION",
        "README.md",
        "Cargo.lock",
        "crates/rewind-init/Cargo.lock",
        "crates/falsim-init/Cargo.lock",
        "fuzz/Cargo.lock",
        "sdk/python/rewind/_proto/cluster_pb2.py",
        "sdk/python/rewind/_proto/cluster_grpc.py",
        "sdk/python/falsim/_proto/cluster_pb2.py",
        "sdk/python/falsim/_proto/cluster_grpc.py",
    }
)

# Strings that must never appear in added lines of any synced patch.
FORBIDDEN_ADDED_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"lunch\s*time\s*surf", re.IGNORECASE),
    re.compile(r"lunchtime\.surf", re.IGNORECASE),
    re.compile(r"\brewind-app\b", re.IGNORECASE),
)

# Ordered path prefix rewrites (longest/most-specific prefixes first).
PATH_PREFIX_MAP: tuple[tuple[str, str], ...] = (
    ("crates/rewind-core/", "crates/falsim-core/"),
    ("crates/rewind-vmm/", "crates/falsim-vmm/"),
    ("crates/rewind-trace/", "crates/falsim-trace/"),
    ("crates/rewind-store/", "crates/falsim-store/"),
    ("crates/rewind-mapped/", "crates/falsim-mapped/"),
    ("crates/rewind-init/", "crates/falsim-init/"),
    ("crates/rewind/", "crates/falsim/"),
    ("proto/rewind/", "proto/falsim/"),
    ("sdk/python/rewind_sdk/", "sdk/python/falsim_sdk/"),
    ("sdk/python/rewind/", "sdk/python/falsim/"),
    ("sdk/java/dev/rewindvm/sdk/", "sdk/java/dev/falsim/sdk/"),
    ("examples/bank-java/dev/rewindvm/sdk/", "examples/bank-java/dev/falsim/sdk/"),
    ("examples/cluster/nested_rewind/", "examples/cluster/nested_falsim/"),
)

# Exact path rewrites (checked before fallback filename rewrites).
PATH_EXACT_MAP: dict[str, str] = {
    "guest/linux/arm64/rewind.c": "guest/linux/arm64/falsim.c",
    "guest/linux/x86/rewind.c": "guest/linux/x86/falsim.c",
    "guest/linux/rewind_common.c": "guest/linux/falsim_common.c",
    "guest/linux/rewind_common.h": "guest/linux/falsim_common.h",
    "nix/rewind.nix": "nix/falsim.nix",
    "nix/in-rewind.sh": "nix/in-falsim.sh",
    "sdk/c/rewind.h": "sdk/c/falsim.h",
    "sdk/c/rewind-cov.c": "sdk/c/falsim-cov.c",
    "sdk/c/rewind-cov.ld": "sdk/c/falsim-cov.ld",
    "sdk/go/rewind.go": "sdk/go/falsim.go",
    "sdk/sh/rewind.sh": "sdk/sh/falsim.sh",
    "sdk/java/dev/rewindvm/sdk/Rewind.java": "sdk/java/dev/falsim/sdk/Falsim.java",
    "sdk/java/dev/rewindvm/sdk/RewindExtension.java": "sdk/java/dev/falsim/sdk/FalsimExtension.java",
    "examples/bank/rewind.h": "examples/bank/falsim.h",
    "examples/counter/rewind.h": "examples/counter/falsim.h",
    "examples/bank-java/dev/rewindvm/sdk/Rewind.java": "examples/bank-java/dev/falsim/sdk/Falsim.java",
    "examples/bank-java/dev/rewindvm/sdk/RewindExtension.java": "examples/bank-java/dev/falsim/sdk/FalsimExtension.java",
    "examples/cluster/jepsen_nats/src/jepsen/rewind.clj": "examples/cluster/jepsen_nats/src/jepsen/falsim.clj",
    "examples/cluster/nested_rewind_hvf.py": "examples/cluster/nested_falsim_hvf.py",
}

# Checkpoint-rollback verb identifiers that keep the word "rewind" in Falsim.
PROTECTED_TOKENS: tuple[str, ...] = (
    "WorkerReq::Rewind",
    "WireReq::Rewind",
    "REWIND_ROLLBACK_FAILED_MARKER",
    "rewind_local",
    "rewind_impl",
    "rewind_calls",
    "rewind_plan_ns",
    "rewind_saved_ram_ns",
    "rewind_copy_ns",
    "RewindRequest",
    "RewindResponse",
    "Rewind(",
    "WorkerOp::Rewind",
    "rpc Rewind(",
    "async def rewind(",
    "def rewind(",
    "fn rewind(",
    "fn rewind_to(",
    "fn rewind_checkpoint(",
    "fn rewind_with_branch",
    "rewind_with_branch_observed",
    "rewind_with_branch",
    "rewind_hit",
    "rewind_pages",
    "rewind_dirty_log_ns",
    "rewind_apply_state_ns",
    "by_rewind",
    "s.Rewind(",
    ".rewind(",
    "rewind_to(",
    "rewind_to_",
    "rewind_checkpoint",
    "rewind_ns",
    "rewinds",
    "rewound",
    "rewinding",
    "can_rewind",
    "last_rewind",
    "branch_rewind",
    "total_rewinds",
    "rewind_count",
    "rewind_latency",
    "rewind_ms",
    "rewind_us",
    ":meth:`rewind`",
    "Cluster.rewind",
    "Rewinds the",
    "Rewind to ",
    "rewind to ",
    "rewind a ",
    "rewind in ",
    "rewind back",
    "rewind it",
    "rewind them",
    "rewind and fork",
    "rewind directly",
    "rewind straight",
    "fzakaria/nixpkgs-multiverse",
)

# Exact ordered string replacements applied to diff hunks and commit messages.
EXACT_REPLACEMENTS: tuple[tuple[str, str], ...] = (
    # What recordings and the kernels in them hold keeps Falsim's first name.
    ('"RewindRewind"', '"FalsumFalsum"'),
    ("Rewind x86-64-v3", "Falsum x86-64-v3"),
    ("Rewind VirtIO ", "Falsum VirtIO "),
    ("rewind-vda", "falsum-vda"),
    ("rewind,arm64-vm", "falsum,arm64-vm"),
    ("rewind,platform", "falsum,platform"),
    ("rewind@{", "falsum@{"),
    ("rewind.cpus", "falsum.cpus"),
    ("rewind.dirents", "falsum.dirents"),
    ("rewind-vm guest rng seed", "falsum-vm guest rng seed"),
    ("rewind-vm virtio-rng", "falsum-vm virtio-rng"),
    ("rewind 2026-11-21 directory image key", "falsum 2026-11-21 directory image key"),
    ('VIRTIO_FS_TAG: &[u8] = b"rewind"', 'VIRTIO_FS_TAG: &[u8] = b"falsum"'),
    ('mount("rewind", mnt, "virtiofs"', 'mount("falsum", mnt, "virtiofs"'),
    ('a.dir("/rewind"', 'a.dir("/falsum"'),
    ("rewind/job.json", "falsum/job.json"),
    ("application/x-rewind-empty", "application/x-falsim-empty"),
    ("x-rewind", "x-falsim"),
    ("x_rewind", "x_falsim"),
    ("ComposeClusterRewind", "ComposeClusterFalsim"),
    ("ComposeNodeRewind", "ComposeNodeFalsim"),
    ("https://github.com/fzakaria/rewindvm", "https://github.com/semistrict/falsim"),
    ("https://github.com/semistrict/rewindvm", "https://github.com/semistrict/falsim"),
    ("github.com/fzakaria/rewindvm", "github.com/semistrict/falsim"),
    ("github.com/semistrict/rewindvm", "github.com/semistrict/falsim"),
    ("github:fzakaria/rewindvm", "github:semistrict/falsim"),
    ("github:semistrict/rewindvm", "github:semistrict/falsim"),
    ("https://rewindvm.dev/counter-time.html", "https://github.com/semistrict/falsim/blob/main/docs/pmu.md"),
    ("https://rewindvm.dev", "https://github.com/semistrict/falsim"),
    # The cache's name and its signing key go together, the key first: it
    # starts with the name.
    (
        "rewindvm.cachix.org-1:N5gL5fQTxBxim2HQNlYVWNYLK1ttOmMU1GP43eo4V5g=",
        "semistrict-falsum.cachix.org-1:CiaiDJ7s7ByIRZHsZUPJNF3yxOLmt8bS7NGV2nd2NmI=",
    ),
    ("rewindvm.cachix.org", "semistrict-falsum.cachix.org"),
    ("dev.rewindvm.sdk", "dev.falsim.sdk"),
    ("dev/rewindvm/sdk", "dev/falsim/sdk"),
    ("rewindvm.dev", "github.com/semistrict/falsim"),
    ("Rewind VM", "Falsim"),
    ("RewindVM", "Falsim"),
    ("rewindvm", "falsim"),
    ('b"rwtrace\\0"', 'b"fltrace\\0"'),
    ('b"rwnet01\\0"', 'b"flnet01\\0"'),
    ('b"rwdxfer\\0"', 'b"fldxfer\\0"'),
    ('b"rwsort02"', 'b"flsort02"'),
    ('b"rwsort03"', 'b"flsort03"'),
    ('b"rwcsnap\\0"', 'b"flcsnap\\0"'),
    ('b"rwckeyf\\0"', 'b"flckeyf\\0"'),
    ('b"rwkeyfr\\0"', 'b"flkeyfr\\0"'),
    ('b"RWW1"', 'b"FLW1"'),
    ('b"RWE3"', 'b"FLE3"'),
    ('b"RCOV"', 'b"FCOV"'),
    ('b"RSCV"', 'b"FSCV"'),
    ("0x564f4352", "0x564f4346"),
    ("0x56435352", "0x56435346"),
    ("0x5257_4e44", "0x464c_534d"),
    ('"RWND"', '"FLSM"'),
    ('"RCOV"', '"FCOV"'),
    ('"RSCV"', '"FSCV"'),
    ("`RCOV`", "`FCOV`"),
    ("`RSCV`", "`FSCV`"),
    ("console=rewind", "console=falsim"),
    ("rewind_sites", "falsim_sites"),
    ("rewind.cluster.v1", "falsim.cluster.v1"),
    ("http://rewind", "http://falsim"),
    ("rewind.sock", "falsim.sock"),
    ("-p rewind", "-p falsim"),
    ("rewind.properties", "falsim.properties"),
    ("rewind.nix", "falsim.nix"),
    ("rewind.h", "falsim.h"),
    ("rewind.c", "falsim.c"),
    ("rewind.go", "falsim.go"),
    ("rewind.sh", "falsim.sh"),
    ("rewind.clj", "falsim.clj"),
    ("rewind_common.h", "falsim_common.h"),
    ("rewind_common.c", "falsim_common.c"),
    ("in-rewind.sh", "in-falsim.sh"),
    ("/dev/rewind-console", "/dev/falsim-console"),
    ("/dev/rewind-cov", "/dev/falsim-cov"),
    ("/dev/rewind", "/dev/falsim"),
    ("/run/rewind", "/run/falsim"),
    ("/rewind/", "/falsim/"),
    ("root/rewind", "root/falsim"),
    (",rewind,", ",falsim,"),
    ("share/rewind", "share/falsim"),
    ("libexec/rewind", "libexec/falsim"),
    (".rwd", ".fls"),
    ("rewind-core", "falsim-core"),
    ("rewind_core", "falsim_core"),
    ("rewind-vmm", "falsim-vmm"),
    ("rewind_vmm", "falsim_vmm"),
    ("rewind-trace", "falsim-trace"),
    ("rewind_trace", "falsim_trace"),
    ("rewind-store", "falsim-store"),
    ("rewind_store", "falsim_store"),
    ("rewind-mapped", "falsim-mapped"),
    ("rewind_mapped", "falsim_mapped"),
    ("rewind-init", "falsim-init"),
    ("rewind_init", "falsim_init"),
    ("rewind-sdk", "falsim-sdk"),
    ("rewind_sdk", "falsim_sdk"),
    ("rewind-cov", "falsim-cov"),
    ("rewind_cov", "falsim_cov"),
    ("rewind-guest", "falsim-guest"),
    ("rewind-initrd", "falsim-initrd"),
    ("rewind-release", "falsim-release"),
    ("rewind-debug", "falsim-debug"),
    ("rewind-static", "falsim-static"),
    ("rewind-tools", "falsim-tools"),
    ("rewind-mke2fs", "falsim-mke2fs"),
    ("rewind-libvoidstar", "falsim-libvoidstar"),
    ("rewind-bench", "falsim-bench"),
    ("rewind-pmu", "falsim-pmu"),
    ("rewind-grpc", "falsim-grpc"),
    ("rewind-amd", "falsim-amd"),
    ("rewind-intel", "falsim-intel"),
    ("x86_64-rewind-", "x86_64-falsim-"),
    ("rewind-x86", "falsim-x86"),
    ("rewind-arm64", "falsim-arm64"),
    ("rewind-cpus", "falsim-cpus"),
    ("rewind-dirents", "falsim-dirents"),
    ("rewind-switch", "falsim-switch"),
    ("rewind-time", "falsim-time"),
    ("rewind-tlb", "falsim-tlb"),
    ("rewind-xstate", "falsim-xstate"),
    ("rewind-extra-config", "falsim-extra-config"),
    ("rewind-busybox", "falsim-busybox"),
    ("rewind-gdb", "falsim-gdb"),
    ("rewind-where", "falsim-where"),
    ("rewind-answers", "falsim-answers"),
    ("rewind-export", "falsim-export"),
    ("rewind-store-sample", "falsim-store-sample"),
    ("rewind-linux-", "falsim-linux-"),
    ("nested_rewind", "nested_falsim"),
    ("nested-rewind", "nested-falsim"),
    ("inRewind", "inFalsim"),
    ("onRewind", "onFalsim"),
    ("rewindFlags", "falsimFlags"),
    ("rewindLayers", "falsimLayers"),
    ("rewindRuntime", "falsimRuntime"),
    ("rewindSandbox", "falsimSandbox"),
    ("rewindBoot", "falsimBoot"),
    ("rewindLib", "falsimLib"),
    ("programs.rewind", "programs.falsim"),
    ("RewindExtension", "FalsimExtension"),
    ("from rewind.", "from falsim."),
    ("from rewind import", "from falsim import"),
    ("import rewind.", "import falsim."),
    ("import rewind\n", "import falsim\n"),
    ("import rewind ", "import falsim "),
    (":mod:`rewind.", ":mod:`falsim."),
    ("rewind_bin", "falsim_bin"),
    ("_rewind_home", "_falsim_home"),
    ("find_rewind_bin", "find_falsim_bin"),
    ("_lock_held_by_rewind", "_lock_held_by_falsim"),
    ("_rewind_socket_responds_to_ping", "_falsim_socket_responds_to_ping"),
    ("CARGO_BIN_EXE_rewind", "CARGO_BIN_EXE_falsim"),
    ("CONFIG_REWIND_", "CONFIG_FALSIM_"),
    ("_REWIND_", "_FALSIM_"),
    ("REWIND_", "FALSIM_"),
    ("[rewind] ", "[falsim] "),
    ('"rewind:"', '"falsim:"'),
)

BRAND_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    # Compose service labels. The `rewind.c`/`rewind.h` filename rules above
    # already cover labels that start with those letters.
    (
        re.compile(r"\brewind\.(?=\*|(?:role|zone|rack|dc|ip|disk_mib|mem_mib)\b)"),
        "falsim.",
    ),
    (re.compile(r"\bstruct rewind_([a-z0-9_]+)\b"), r"struct falsim_\1"),
    (re.compile(r"\benum rewind_([a-z0-9_]+)\b"), r"enum falsim_\1"),
    (re.compile(r"`rewind(\s+[^`]*)`"), r"`falsim\1`"),
    (re.compile(r"`rewind`"), "`falsim`"),
    (re.compile(r"``rewind(\s+[^`]*)``"), r"``falsim\1``"),
    (re.compile(r"``rewind``"), "``falsim``"),
    (re.compile(r"(?m)^(\s*\$ )rewind\b"), r"\1falsim"),
    (re.compile(r'"rewind"'), '"falsim"'),
    (re.compile(r"'rewind'"), "'falsim'"),
    (re.compile(r"/bin/rewind\b"), "/bin/falsim"),
    (re.compile(r"/rewind\b"), "/falsim"),
    (re.compile(r"\brewind: "), "falsim: "),
    (re.compile(r"\bpackages\.\$\{system\}\.rewind\b"), "packages.${system}.falsim"),
    (re.compile(r"\bRewind's\b"), "Falsim's"),
    (re.compile(r"\bRewind\b"), "Falsim"),
    (re.compile(r"\bREWIND\b"), "FALSIM"),
    (
        re.compile(
            r"\brewind (run|check|nix|build|ls|show|log|ps|cat|files|shell|gdb|"
            r"blame|where|threads|time|fork|replay|prune|remove|gc|export|import|"
            r"doctor|pmu|generate|bugreport|cluster|layer|events|compare|diff|"
            r"summary|--version|--help)\b"
        ),
        r"falsim \1",
    ),
    (re.compile(r"\brewind_([a-z0-9_]+)"), r"falsim_\1"),
    (re.compile(r"\brewind-([a-z0-9_-]+)"), r"falsim-\1"),
)


@dataclass
class TransformedCommit:
    sha: str
    subject: str
    patch_text: str | None
    kept_paths: list[str]
    dropped_paths: list[str]
    warnings: list[str]


def run_git(
    repo: Path,
    args: list[str],
    *,
    check: bool = True,
    capture: bool = True,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", *args],
        cwd=repo,
        text=True,
        capture_output=capture,
        check=check,
    )


def is_excluded_path(path: str, *, include_packaging: bool) -> bool:
    if path in EXCLUDED_EXACT:
        return True
    if any(path.startswith(prefix) for prefix in EXCLUDED_PREFIXES):
        return True
    if not include_packaging and path in PACKAGING_PROTECTED:
        return True
    return False


def translate_path(path: str) -> str:
    if path == "/dev/null":
        return path
    if path in PATH_EXACT_MAP:
        return PATH_EXACT_MAP[path]
    for old_prefix, new_prefix in PATH_PREFIX_MAP:
        if path.startswith(old_prefix):
            rest = path[len(old_prefix) :]
            if old_prefix.endswith("sdk/") and rest == "Rewind.java":
                rest = "Falsim.java"
            elif old_prefix.endswith("sdk/") and rest == "RewindExtension.java":
                rest = "FalsimExtension.java"
            return new_prefix + rest
    if path.startswith("guest/linux/rewind-") and path.endswith(".patch"):
        return "guest/linux/falsim-" + path[len("guest/linux/rewind-") :]
    return path


def translate_text(text: str) -> str:
    sentinels: list[tuple[str, str]] = []
    for idx, tok in enumerate(PROTECTED_TOKENS):
        if tok in text:
            key = f"__FALSIM_SYNC_PROTECT_{idx}__"
            sentinels.append((key, tok))
            text = text.replace(tok, key)

    for old, new in EXACT_REPLACEMENTS:
        if old in text:
            text = text.replace(old, new)

    for pat, repl in BRAND_PATTERNS:
        text = pat.sub(repl, text)

    for key, tok in reversed(sentinels):
        text = text.replace(key, tok)

    return text


def translate_blob(content: bytes) -> bytes:
    """Translate a whole file exactly as its lines are translated in a hunk."""
    try:
        text = content.decode("utf-8")
    except UnicodeDecodeError:
        return content
    return "\n".join(translate_text(line) for line in text.split("\n")).encode("utf-8")


def store_translated_blob(repo: Path, sha: str) -> str:
    """Store the translation of blob `sha` in `repo` and return its object ID."""
    if set(sha) == {"0"}:
        return sha
    content = subprocess.run(
        ["git", "cat-file", "blob", sha], cwd=repo, capture_output=True, check=True
    ).stdout
    stored = subprocess.run(
        ["git", "hash-object", "-w", "--stdin"],
        cwd=repo,
        input=translate_blob(content),
        capture_output=True,
        check=True,
    ).stdout
    return stored.decode("ascii").strip()


def _unquote_git_path(raw: str) -> str:
    if len(raw) >= 2 and raw[0] == '"' and raw[-1] == '"':
        return raw[1:-1]
    return raw


def _parse_diff_git_paths(header_line: str) -> tuple[str, str] | None:
    m = re.match(r'^diff --git ("?a/[^"]+"?|a/\S+) ("?b/[^"]+"?|b/\S+)$', header_line)
    if not m:
        return None
    left = _unquote_git_path(m.group(1))
    right = _unquote_git_path(m.group(2))
    if left.startswith("a/"):
        left = left[2:]
    if right.startswith("b/"):
        right = right[2:]
    return left, right


def _translate_diff_section(
    section_lines: list[str],
    *,
    include_packaging: bool,
    store_blob: Callable[[str], str] | None = None,
) -> tuple[list[str] | None, str | None, str | None, list[str]]:
    """Translate one `diff --git ...` file section.

    Returns `(translated_lines_or_None, kept_dst_path, dropped_src_path, warnings)`.
    """
    warnings: list[str] = []
    parsed = _parse_diff_git_paths(section_lines[0])
    if parsed is None:
        return section_lines, None, None, ["unparsed diff --git header kept verbatim"]

    src_orig, dst_orig = parsed
    if is_excluded_path(src_orig, include_packaging=include_packaging) or is_excluded_path(
        dst_orig, include_packaging=include_packaging
    ):
        return None, None, dst_orig, warnings

    src_new = translate_path(src_orig)
    dst_new = translate_path(dst_orig)

    is_binary = any(
        line.startswith("GIT binary patch") or line.startswith("Binary files ")
        for line in section_lines[1:12]
    )

    out: list[str] = [f"diff --git a/{src_new} b/{dst_new}"]
    in_binary_body = False
    in_hunk = False

    for line in section_lines[1:]:
        if in_binary_body:
            out.append(line)
            continue

        if line.startswith("GIT binary patch"):
            in_binary_body = True
            warnings.append(f"binary diff kept verbatim: {dst_new}")
            out.append(line)
            continue

        if line.startswith("Binary files "):
            out.append(f"Binary files a/{src_new} and b/{dst_new} differ")
            warnings.append(f"binary file summary for {dst_new}; pass --binary if needed")
            continue

        if not in_hunk:
            if line.startswith("rename from "):
                out.append(f"rename from {translate_path(line[len('rename from '):])}")
                continue
            if line.startswith("rename to "):
                out.append(f"rename to {translate_path(line[len('rename to '):])}")
                continue
            if line.startswith("copy from "):
                out.append(f"copy from {translate_path(line[len('copy from '):])}")
                continue
            if line.startswith("copy to "):
                out.append(f"copy to {translate_path(line[len('copy to '):])}")
                continue
            if line.startswith("--- "):
                raw = line[4:]
                if raw == "/dev/null":
                    out.append("--- /dev/null")
                else:
                    p = raw[2:] if raw.startswith("a/") else raw
                    out.append(f"--- a/{translate_path(p)}")
                continue
            if line.startswith("+++ "):
                raw = line[4:]
                if raw == "/dev/null":
                    out.append("+++ /dev/null")
                else:
                    p = raw[2:] if raw.startswith("b/") else raw
                    out.append(f"+++ b/{translate_path(p)}")
                continue
            if line.startswith("@@ "):
                in_hunk = True
                # Preserve @@ -l,s +l,s @@ range; translate optional trailing heading.
                parts = line.split("@@", 2)
                if len(parts) == 3 and parts[2]:
                    out.append(f"@@{parts[1]}@@{translate_text(parts[2])}")
                else:
                    out.append(line)
                continue
            index = INDEX_RE.match(line)
            if index:
                # A binary patch needs the blobs upstream has. A text patch
                # names translated blobs, which `git am --3way` merges from,
                # and names none when there is no repository to store them in.
                if is_binary:
                    out.append(line)
                elif store_blob is not None:
                    old, new, mode = index.groups()
                    out.append(f"index {store_blob(old)}..{store_blob(new)}{mode or ''}")
                continue
            out.append(line)
            continue

        # Inside a unified diff hunk.
        if line.startswith("@@ "):
            parts = line.split("@@", 2)
            if len(parts) == 3 and parts[2]:
                out.append(f"@@{parts[1]}@@{translate_text(parts[2])}")
            else:
                out.append(line)
            continue
        if line == "\\ No newline at end of file":
            out.append(line)
            continue
        if is_binary:
            out.append(line)
            continue

        if line and line[0] in ("+", "-", " "):
            prefix = line[0]
            translated_body = translate_text(line[1:])
            if prefix == "+":
                for pat in FORBIDDEN_ADDED_PATTERNS:
                    if pat.search(translated_body):
                        raise ValueError(
                            f"Refusing patch for {dst_new}: forbidden proprietary string "
                            f"matched {pat.pattern!r} in added line: {translated_body!r}"
                        )
            out.append(prefix + translated_body)
        else:
            out.append(line)

    return out, dst_new, None, warnings


def transform_mbox_patch(
    mbox: str,
    sha: str,
    *,
    include_packaging: bool,
    store_blob: Callable[[str], str] | None = None,
) -> TransformedCommit:
    """Transform a single `git format-patch` mbox string for Falsim.

    `store_blob` maps an upstream blob's ID to its translation's ID, so the
    patch can be merged three ways.
    """
    lines = mbox.splitlines()

    # Locate the separator line `---` between commit message and diff/stat.
    sep_idx = None
    for i, line in enumerate(lines):
        if line == "---":
            sep_idx = i
            break
    if sep_idx is None:
        raise ValueError(f"Commit {sha} format-patch has no '---' separator")

    header_and_msg = lines[:sep_idx]
    rest = lines[sep_idx + 1 :]

    # Split headers from commit body at the first empty line.
    blank_idx = None
    for i, line in enumerate(header_and_msg):
        if line == "":
            blank_idx = i
            break
    if blank_idx is None:
        mail_headers = header_and_msg
        msg_body: list[str] = []
    else:
        mail_headers = header_and_msg[:blank_idx]
        msg_body = header_and_msg[blank_idx + 1 :]

    # Translate Subject header lines and commit message body.
    subject = ""
    new_headers: list[str] = []
    in_subject = False
    for h in mail_headers:
        if h.startswith("Subject: "):
            in_subject = True
            translated = translate_text(h[len("Subject: ") :])
            subject = re.sub(r"^\[PATCH[^\]]*\]\s*", "", translated)
            new_headers.append("Subject: " + translated)
        elif in_subject and (h.startswith(" ") or h.startswith("\t")):
            translated = translate_text(h)
            subject += " " + translated.strip()
            new_headers.append(translated)
        else:
            in_subject = False
            new_headers.append(h)

    new_body = [translate_text(line) for line in msg_body]

    # Split `rest` into `diff --git ...` sections (ignoring diffstat before first diff
    # and trailing `-- \n<git version>` signature).
    first_diff = None
    for i, line in enumerate(rest):
        if line.startswith("diff --git "):
            first_diff = i
            break

    if first_diff is None:
        return TransformedCommit(
            sha=sha,
            subject=subject,
            patch_text=None,
            kept_paths=[],
            dropped_paths=[],
            warnings=["commit has no file diffs"],
        )

    # Trim trailing git format-patch signature (`-- ` followed by git version).
    end_idx = len(rest)
    for i in range(len(rest) - 1, first_diff, -1):
        if rest[i] == "-- ":
            end_idx = i
            break

    diff_lines = rest[first_diff:end_idx]
    sections: list[list[str]] = []
    cur: list[str] = []
    for line in diff_lines:
        if line.startswith("diff --git "):
            if cur:
                sections.append(cur)
            cur = [line]
        else:
            cur.append(line)
    if cur:
        sections.append(cur)

    kept_sections: list[list[str]] = []
    kept_paths: list[str] = []
    dropped_paths: list[str] = []
    warnings: list[str] = []

    for sec in sections:
        translated_sec, kept, dropped, sec_warnings = _translate_diff_section(
            sec, include_packaging=include_packaging, store_blob=store_blob
        )
        warnings.extend(sec_warnings)
        if dropped is not None:
            dropped_paths.append(dropped)
        if translated_sec is not None:
            kept_sections.append(translated_sec)
            if kept is not None:
                kept_paths.append(kept)

    if not kept_sections:
        return TransformedCommit(
            sha=sha,
            subject=subject,
            patch_text=None,
            kept_paths=[],
            dropped_paths=dropped_paths,
            warnings=warnings,
        )

    # Append Synced-From trailer (and note omitted paths if any).
    while new_body and new_body[-1] == "":
        new_body.pop()
    if new_body:
        new_body.append("")
    if dropped_paths:
        new_body.append(f"Omitted-Paths: {', '.join(dropped_paths)}")
    new_body.append(f"Synced-From: {sha}")

    # Rebuild full mbox patch.
    out_lines = [*new_headers, "", *new_body, "---", ""]
    for sec in kept_sections:
        out_lines.extend(sec)
    out_lines.append("")

    return TransformedCommit(
        sha=sha,
        subject=subject,
        patch_text="\n".join(out_lines),
        kept_paths=kept_paths,
        dropped_paths=dropped_paths,
        warnings=warnings,
    )


def find_last_synced_sha(repo: Path) -> str | None:
    res = run_git(repo, ["log", "--grep=^Synced-From:", "-n", "1", "--format=%B"])
    m = SYNCED_FROM_RE.search(res.stdout)
    return m.group(1) if m else None


def resolve_fetch_source(repo: Path, remote: str | None, url: str) -> str:
    if remote:
        remotes = set(run_git(repo, ["remote"]).stdout.splitlines())
        if remote in remotes:
            return remote
    return url


def fetch_upstream_tip(repo: Path, source: str, branch: str) -> str:
    target_ref = "refs/sync-upstream/tip"
    run_git(
        repo,
        ["fetch", "--no-tags", source, f"+refs/heads/{branch}:{target_ref}"],
        capture=False,
    )
    return run_git(repo, ["rev-parse", target_ref]).stdout.strip()


def resolve_commit_list(
    repo: Path,
    args: argparse.Namespace,
    tip_sha: str | None,
) -> tuple[list[str], str]:
    if args.commit:
        sha = run_git(repo, ["rev-parse", args.commit]).stdout.strip()
        return [sha], f"single commit {sha[:10]}"

    if args.commits:
        rev_args = ["rev-list", "--reverse"]
        if not args.include_merges:
            rev_args.append("--no-merges")
        rev_args.append(args.commits)
        shas = [s for s in run_git(repo, rev_args).stdout.splitlines() if s]
        return shas, args.commits

    assert tip_sha is not None
    base = args.since
    source_desc = "--since"
    if not base:
        base = find_last_synced_sha(repo)
        if base:
            source_desc = "last Synced-From trailer"
        else:
            base = DEFAULT_FORK_BASE
            source_desc = "default fork base"

    # Verify base exists in the fetched object graph.
    check = run_git(repo, ["cat-file", "-e", f"{base}^{{commit}}"], check=False)
    if check.returncode != 0:
        raise RuntimeError(
            f"Base commit {base} ({source_desc}) is not in the fetched history. "
            "Pass --since <upstream-sha> explicitly."
        )

    rev_args = ["rev-list", "--reverse"]
    if not args.include_merges:
        rev_args.append("--no-merges")
    rev_args.append(f"{base}..{tip_sha}")
    shas = [s for s in run_git(repo, rev_args).stdout.splitlines() if s]
    return shas, f"{base[:10]}..{tip_sha[:10]} ({source_desc})"


def ensure_clean_worktree(repo: Path) -> None:
    status = run_git(repo, ["status", "--porcelain"]).stdout.strip()
    if status:
        raise RuntimeError(
            "Working tree has uncommitted changes. Commit or stash them before syncing, "
            "or run with --dry-run / --write-patches."
        )


def parse_args(argv: list[str]) -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description="Pull and translate commits from upstream fzakaria/rewindvm into Falsim."
    )
    p.add_argument(
        "--url",
        default=DEFAULT_URL,
        help=f"Repository URL to fetch from (default: {DEFAULT_URL})",
    )
    p.add_argument(
        "--remote",
        default=None,
        help="Existing git remote name to fetch from instead of --url",
    )
    p.add_argument(
        "--branch",
        default=DEFAULT_BRANCH,
        help=f"Upstream branch to fetch (default: {DEFAULT_BRANCH})",
    )
    p.add_argument(
        "--no-fetch",
        action="store_true",
        help="Do not fetch; resolve --commit/--commits/refs from local git objects",
    )
    p.add_argument(
        "--since",
        default=None,
        help=(
            "Upstream commit SHA to sync after (defaults to the latest Synced-From "
            f"trailer in HEAD's history, or fork base {DEFAULT_FORK_BASE[:10]})"
        ),
    )
    p.add_argument(
        "--commits",
        default=None,
        help="Explicit git rev-list range to sync (e.g. abc1234..def5678)",
    )
    p.add_argument(
        "--commit",
        default=None,
        help="Single upstream commit SHA to sync",
    )
    p.add_argument(
        "--include-merges",
        action="store_true",
        help="Include merge commits instead of --no-merges",
    )
    p.add_argument(
        "--include-packaging",
        action="store_true",
        help="Also include upstream diffs to LICENSE, VERSION, README.md, and Cargo.lock",
    )
    p.add_argument(
        "--new-branch",
        default=None,
        help="Create and switch to a new branch before applying commits",
    )
    p.add_argument(
        "--reject",
        action="store_true",
        help="Pass --reject to git am so non-conflicting hunks apply and conflicts write .rej files",
    )
    p.add_argument(
        "--dry-run",
        action="store_true",
        help="Show commits, translated paths, and skipped proprietary files without applying",
    )
    p.add_argument(
        "--write-patches",
        default=None,
        help="Write translated .patch files into this directory instead of running git am",
    )
    return p.parse_args(argv)


def main(argv: list[str]) -> int:
    args = parse_args(argv)
    repo = Path(run_git(Path.cwd(), ["rev-parse", "--show-toplevel"]).stdout.strip())

    if not args.dry_run and not args.write_patches:
        ensure_clean_worktree(repo)

    tip_sha: str | None = None
    if not args.no_fetch:
        source = resolve_fetch_source(repo, args.remote, args.url)
        print(f"Fetching {args.branch} from {source} ...")
        tip_sha = fetch_upstream_tip(repo, source, args.branch)
    elif not args.commit and not args.commits:
        tip_sha = run_git(repo, ["rev-parse", "refs/sync-upstream/tip"]).stdout.strip()

    shas, range_desc = resolve_commit_list(repo, args, tip_sha)
    if not shas:
        print(f"Up to date: no new commits in {range_desc}.")
        return 0

    print(f"Found {len(shas)} upstream commit(s) in {range_desc}:")

    transformed: list[TransformedCommit] = []
    for sha in shas:
        mbox = run_git(
            repo,
            ["format-patch", "-1", "--binary", "--full-index", "--stdout", sha],
        ).stdout
        tc = transform_mbox_patch(
            mbox,
            sha,
            include_packaging=args.include_packaging,
            store_blob=None if args.dry_run else partial(store_translated_blob, repo),
        )
        transformed.append(tc)

        status = "KEEP" if tc.patch_text else "SKIP"
        extra = ""
        if tc.dropped_paths:
            extra = f" (dropped {len(tc.dropped_paths)} excluded path(s))"
        print(f"  [{status}] {sha[:10]} {tc.subject}{extra}")
        if args.dry_run:
            for p in tc.kept_paths:
                print(f"         + {p}")
            for p in tc.dropped_paths:
                print(f"         - (excluded) {p}")
            for w in tc.warnings:
                print(f"         ! {w}")

    applicable = [t for t in transformed if t.patch_text is not None]
    if not applicable:
        print("All commits only touched excluded paths; nothing to apply.")
        return 0

    if args.dry_run:
        print(f"Dry run complete: {len(applicable)} patch(es) ready to apply.")
        return 0

    if args.write_patches:
        out_dir = Path(args.write_patches)
        out_dir.mkdir(parents=True, exist_ok=True)
        for idx, tc in enumerate(applicable, start=1):
            slug = re.sub(r"[^a-zA-Z0-9._-]+", "-", tc.subject).strip("-")[:50] or "commit"
            patch_file = out_dir / f"{idx:04d}-{tc.sha[:10]}-{slug}.patch"
            assert tc.patch_text is not None
            patch_file.write_text(tc.patch_text, encoding="utf-8")
        print(f"Wrote {len(applicable)} patch(es) to {out_dir}")
        return 0

    if args.new_branch:
        run_git(repo, ["checkout", "-b", args.new_branch], capture=False)

    patch_dir = Path(tempfile.mkdtemp(prefix="falsim-sync-"))
    patch_files: list[str] = []
    try:
        for idx, tc in enumerate(applicable, start=1):
            p = patch_dir / f"{idx:04d}-{tc.sha[:10]}.patch"
            assert tc.patch_text is not None
            p.write_text(tc.patch_text, encoding="utf-8")
            patch_files.append(str(p))

        am_args = ["am", "--reject" if args.reject else "--3way"]
        am_args.extend(patch_files)
        print(f"Applying {len(patch_files)} translated commit(s) via git {' '.join(am_args[:2])} ...")
        am = run_git(repo, am_args, check=False, capture=False)
        if am.returncode != 0:
            print(
                "\nSync paused due to a patch conflict.\n"
                "Resolve conflicts, stage with `git add`, then run `git am --continue`\n"
                "(or `git am --skip` / `git am --abort`).\n"
                f"Translated patches were preserved in: {patch_dir}",
                file=sys.stderr,
            )
            return am.returncode
    finally:
        # Remove temp patches only after a clean `git am` completion.
        am_path_str = run_git(repo, ["rev-parse", "--git-path", "rebase-apply"]).stdout.strip()
        am_dir = Path(am_path_str) if Path(am_path_str).is_absolute() else (repo / am_path_str)
        if not am_dir.exists() and patch_dir.exists():
            shutil.rmtree(patch_dir, ignore_errors=True)

    all_paths = {p for tc in applicable for p in tc.kept_paths}
    print(f"\nSynced {len(applicable)} commit(s) into Falsim.")
    if any(p.startswith("proto/") for p in all_paths):
        print(
            "Note: proto/ changed. Regenerate sdk/python/falsim/_proto/ and "
            "crates/falsim-core/src/cluster_proto.rs."
        )
    if any(p.endswith("Cargo.toml") for p in all_paths):
        print(
            "Note: Cargo.toml changed. Check workspace path dependency versions "
            "and refresh Cargo.lock."
        )

    prose_script = repo / "tools" / "check-prose.py"
    if prose_script.exists():
        print("Running tools/check-prose.py ...")
        prose = subprocess.run([sys.executable, str(prose_script)], cwd=repo)
        if prose.returncode != 0:
            print(
                "Warning: tools/check-prose.py reported violations in synced commits.",
                file=sys.stderr,
            )
            return prose.returncode

    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main(sys.argv[1:]))
    except Exception as exc:
        print(f"sync_upstream: error: {exc}", file=sys.stderr)
        raise SystemExit(1)
