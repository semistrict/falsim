#!/usr/bin/env python3
"""Run a Falsim CLI invocation and record tool usage for an eval."""

import json
import os
from pathlib import Path
import subprocess
import sys
import time


def main():
    args = sys.argv[1:]
    started = time.monotonic()
    entry = {"argv": args}
    if "--plan" in args and args.index("--plan") + 1 < len(args):
        path = Path(args[args.index("--plan") + 1])
        if path.is_file():
            entry["plan"] = path.read_text()[:8192]
    status = subprocess.run([os.environ["EVAL_FALSIM"], *args]).returncode
    entry.update(exit=status, seconds=round(time.monotonic() - started, 3))
    with open(os.environ["EVAL_LOG"], "a", encoding="utf-8") as log:
        print(json.dumps(entry), file=log)
    return status


if __name__ == "__main__":
    sys.exit(main())
