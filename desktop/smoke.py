"""On Apple Silicon run python3 desktop/smoke.py Falsim.app busybox.erofs."""

import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path


def smoke(bundle: Path, root: Path, project: Path) -> None:
    contents = bundle / "Contents"
    cli = contents / "Resources/bin/falsim"
    env = dict(os.environ, HOME=str(project), FALSIM_WORKDIR=str(project))
    for key in ("ELECTRON_RUN_AS_NODE", "FALSIM_KERNEL", "FALSIM_INITRD", "FALSIM_DESKTOP", "FALSIM_HOME"):
        env.pop(key, None)

    def run(*args: str) -> subprocess.CompletedProcess:
        return subprocess.run(
            [cli, *args], env=env, cwd=project, timeout=60, capture_output=True, text=True
        )

    assert run("--version").returncode == 2
    with subprocess.Popen(
        [contents / "MacOS/Falsim", f"--user-data-dir={project}/profile"],
        cwd=project,
        env=env,
    ) as app:
        try:
            deadline = time.monotonic() + 30
            while run("--version").returncode:
                assert app.poll() is None and time.monotonic() < deadline, "app did not start"
                time.sleep(0.2)
            result = run("run", "--root", str(root), "--name", "desktop", "--", "/bin/sh", "-c", "echo desktop-ok")
            assert result.returncode == 0 and "desktop-ok" in result.stdout, result
            replay = run("replay", "desktop", "--machine", "every")
            assert replay.returncode == 0, replay
        finally:
            app.terminate()
            try:
                app.wait(timeout=10)
            except subprocess.TimeoutExpired:
                app.kill()
                raise
    assert run("--version").returncode == 2


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as directory:
        smoke(Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve(), Path(directory))
