#!/usr/bin/env python3
"""Minimal mock `docker` CLI for hermetic Falsim OCI and Dockerfile tests.

Configured by environment variables:
  MOCK_DOCKER_STATE: path to a JSON file containing:
    {
      "images": {
        "<name_or_id>": {
          "id": "sha256:...",
          "os": "linux",
          "arch": "amd64",
          "archive": "/path/to/oci-archive.tar"
        }
      },
      "build": {
        "image_id": "sha256:...",
        "os": "linux",
        "arch": "amd64",
        "archive": "/path/to/oci-archive.tar",
        "require_load": false
      }
    }
  MOCK_DOCKER_LOG: optional path to append JSON lines describing each call.
"""

import json
import os
import shutil
import sys
from pathlib import Path


def _log_call(argv: list[str]) -> None:
    log_path = os.environ.get("MOCK_DOCKER_LOG")
    if not log_path:
        return
    with open(log_path, "a", encoding="utf-8") as fh:
        fh.write(json.dumps({"argv": argv}) + "\n")


def _load_state() -> tuple[Path, dict]:
    state_path = os.environ.get("MOCK_DOCKER_STATE")
    if not state_path:
        sys.stderr.write("MOCK_DOCKER_STATE not set\n")
        sys.exit(1)
    p = Path(state_path)
    return p, json.loads(p.read_text(encoding="utf-8"))


def _save_state(path: Path, data: dict) -> None:
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(data), encoding="utf-8")
    tmp.replace(path)


def _cmd_image_inspect(args: list[str], state: dict) -> int:
    # Expected: image inspect --format <fmt> <ref>
    ref = args[-1]
    img = state.get("images", {}).get(ref)
    if img is None:
        sys.stderr.write(f"Error: No such image: {ref}\n")
        return 1
    sys.stdout.write(f"{img['id']}\t{img.get('os', 'linux')}\t{img.get('arch', '')}\n")
    return 0


def _cmd_save(args: list[str], state: dict) -> int:
    # Expected: save -o <out> <ref>
    out_path = None
    ref = None
    i = 0
    while i < len(args):
        if args[i] == "-o" and i + 1 < len(args):
            out_path = args[i + 1]
            i += 2
        else:
            ref = args[i]
            i += 1
    if not out_path or not ref:
        sys.stderr.write("usage: docker save -o <file> <image>\n")
        return 1
    images = state.get("images", {})
    img = images.get(ref)
    if img is None:
        img = next((v for v in images.values() if v.get("id") == ref), None)
    if img is None:
        sys.stderr.write(f"Error: No such image: {ref}\n")
        return 1
    shutil.copyfile(img["archive"], out_path)
    return 0


def _cmd_build(args: list[str], state_path: Path, state: dict) -> int:
    build_cfg = state.get("build")
    if not build_cfg:
        sys.stderr.write("mock docker: no build config\n")
        return 1

    platform = None
    iidfile = None
    dockerfile = None
    target = None
    tag = None
    load = False
    build_args = []
    positional = []

    i = 0
    while i < len(args):
        a = args[i]
        if a == "--platform" and i + 1 < len(args):
            platform = args[i + 1]
            i += 2
        elif a == "--iidfile" and i + 1 < len(args):
            iidfile = args[i + 1]
            i += 2
        elif a == "-f" and i + 1 < len(args):
            dockerfile = args[i + 1]
            i += 2
        elif a == "--target" and i + 1 < len(args):
            target = args[i + 1]
            i += 2
        elif a == "-t" and i + 1 < len(args):
            tag = args[i + 1]
            i += 2
        elif a == "--build-arg" and i + 1 < len(args):
            build_args.append(args[i + 1])
            i += 2
        elif a == "--load":
            load = True
            i += 1
        else:
            positional.append(a)
            i += 1

    if not positional or not Path(positional[-1]).is_dir():
        sys.stderr.write(f"mock docker build: invalid context {positional!r}\n")
        return 1
    if dockerfile and not Path(dockerfile).is_file():
        sys.stderr.write(f"mock docker build: missing dockerfile {dockerfile}\n")
        return 1

    expected_platform = build_cfg.get("expected_platform")
    if expected_platform and platform != expected_platform:
        sys.stderr.write(
            f"mock docker build: expected --platform {expected_platform}, got {platform}\n"
        )
        return 1

    image_id = build_cfg["image_id"]
    if iidfile:
        Path(iidfile).write_text(image_id + "\n", encoding="utf-8")

    require_load = bool(build_cfg.get("require_load", False))
    if not require_load or load:
        entry = {
            "id": image_id,
            "os": build_cfg.get("os", "linux"),
            "arch": build_cfg.get("arch", ""),
            "archive": build_cfg["archive"],
            "target": target,
            "build_args": build_args,
        }
        images = state.setdefault("images", {})
        images[image_id] = entry
        if tag:
            images[tag] = entry
        _save_state(state_path, state)
    return 0


def main() -> int:
    argv = sys.argv[1:]
    _log_call(argv)
    state_path, state = _load_state()
    if len(argv) >= 2 and argv[0] == "image" and argv[1] == "inspect":
        return _cmd_image_inspect(argv[2:], state)
    if len(argv) >= 1 and argv[0] == "save":
        return _cmd_save(argv[1:], state)
    if len(argv) >= 1 and argv[0] == "build":
        return _cmd_build(argv[1:], state_path, state)
    sys.stderr.write(f"mock docker: unsupported args {argv!r}\n")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
