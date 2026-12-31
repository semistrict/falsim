"""End-to-end tests for OCI/Docker image resolution and Docker Compose support.

Covers:
1. Hermetic offline multi-layer gzipped `oci-archive:` image with whiteouts,
   opaque directories, `/etc/passwd` user resolution, `Entrypoint`/`Cmd`/`Env`/
   `WorkingDir` defaults, Compose named volumes -> ext4 disk, relative file bind
   mounts via VirtioFS, `falsim cluster from-compose`, `falsim cluster pull`,
   `falsim cluster run docker-compose.yml`, `falsim cluster explore`,
   `falsim cluster replay --machine every`, and Python SDK parity.
2. Optional live Docker Hub `alpine:3.21` 2-node Compose run + offline cache hit
   + `--machine every` replay when `FALSIM_OCI_LIVE_TESTS=1`.
"""

import asyncio
import gzip
import hashlib
import io
import json
import os
import platform
import shutil
import sqlite3
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from falsim import Cluster

FIXTURES = Path(__file__).resolve().parent / "fixtures"
REPO_ROOT = Path(__file__).resolve().parents[3]


def _find_falsim_bin() -> str:
    env_bin = os.environ.get("FALSIM_BIN")
    if env_bin and os.path.isfile(env_bin):
        return env_bin
    for rel in ("target/debug/falsim", "target/release/falsim"):
        cand = REPO_ROOT / rel
        if cand.is_file():
            return str(cand)
    found = shutil.which("falsim")
    if found:
        return found
    raise FileNotFoundError("falsim binary not found; set FALSIM_BIN or build target/debug/falsim")


def _oci_arch() -> str:
    m = platform.machine().lower()
    if m in ("aarch64", "arm64"):
        return "arm64"
    return "amd64"


def _add_tar_bytes(
    tf: tarfile.TarFile,
    name: str,
    data: bytes,
    *,
    mode: int = 0o644,
    uid: int = 0,
    gid: int = 0,
) -> None:
    info = tarfile.TarInfo(name=name)
    info.size = len(data)
    info.mode = mode
    info.uid = uid
    info.gid = gid
    info.mtime = 1
    tf.addfile(info, io.BytesIO(data))


def _add_tar_dir(
    tf: tarfile.TarFile,
    name: str,
    *,
    mode: int = 0o755,
    uid: int = 0,
    gid: int = 0,
) -> None:
    info = tarfile.TarInfo(name=name)
    info.type = tarfile.DIRTYPE
    info.mode = mode
    info.uid = uid
    info.gid = gid
    info.mtime = 1
    tf.addfile(info)


def _gzip_bytes(raw: bytes) -> bytes:
    buf = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=buf, mtime=0) as gz:
        gz.write(raw)
    return buf.getvalue()


def _sha256_digest(data: bytes) -> str:
    return f"sha256:{hashlib.sha256(data).hexdigest()}"


def _build_oci_archive(guest_bin: Path, out_tar: Path) -> None:
    """Creates a three-layer gzipped OCI image layout tarball."""
    bin_bytes = guest_bin.read_bytes()

    # The next layer hides both a top-level name and an inherited subtree.
    l0_raw = io.BytesIO()
    with tarfile.open(fileobj=l0_raw, mode="w") as tf:
        _add_tar_bytes(tf, "root-stale", b"hidden")
        _add_tar_bytes(tf, "etc/old", b"hidden")
    l0_gz = _gzip_bytes(l0_raw.getvalue())
    l0_digest = _sha256_digest(l0_gz)

    # Layer 1: base filesystem + binary + /etc/passwd + files to whiteout.
    l1_raw = io.BytesIO()
    with tarfile.open(fileobj=l1_raw, mode="w") as tf:
        _add_tar_dir(tf, "app", mode=0o755)
        _add_tar_dir(tf, "app/owned_by_1000", mode=0o700, uid=1000, gid=1000)
        _add_tar_dir(tf, "data", mode=0o777)
        _add_tar_dir(tf, "etc", mode=0o755)
        _add_tar_dir(tf, "usr/bin", mode=0o755)
        _add_tar_dir(tf, "var/old", mode=0o755)
        _add_tar_bytes(tf, "usr/bin/oci_guest_check", bin_bytes, mode=0o755)
        _add_tar_bytes(tf, "etc/passwd", b"root:x:0:0::/root:/bin/sh\nappuser:x:1000:1000::/app:/bin/sh\n")
        _add_tar_bytes(tf, "etc/group", b"root:x:0:\nappuser:x:1000:\n")
        _add_tar_bytes(tf, "etc/keep.txt", b"keep\n")
        _add_tar_bytes(tf, "etc/readonly.txt", b"ro\n", mode=0o444)
        _add_tar_bytes(tf, "etc/remove_me.txt", b"delete me\n")
        _add_tar_bytes(tf, "var/old/stale.txt", b"stale\n")
        _add_tar_bytes(tf, ".wh..wh..opq", b"")
        _add_tar_bytes(tf, "real/keep", b"kept")
        alias = tarfile.TarInfo("alias")
        alias.type = tarfile.SYMTYPE
        alias.linkname = "real"
        tf.addfile(alias)
    l1_gz = _gzip_bytes(l1_raw.getvalue())
    l1_diff_id = _sha256_digest(l1_raw.getvalue())
    l1_digest = _sha256_digest(l1_gz)

    # Layer 2: whiteout + opaque dir + fresh file.
    l2_raw = io.BytesIO()
    with tarfile.open(fileobj=l2_raw, mode="w") as tf:
        _add_tar_bytes(tf, "alias/.wh..wh..opq", b"")
        _add_tar_dir(tf, "alias")
        _add_tar_bytes(tf, "alias/new", b"added")
        _add_tar_bytes(tf, "etc/.wh.remove_me.txt", b"")
        _add_tar_bytes(tf, "etc/layer2.txt", b"layer2\n")
        link = tarfile.TarInfo("etc/keep-alias.txt")
        link.type = tarfile.LNKTYPE
        link.linkname = "etc/keep.txt"
        tf.addfile(link)
        _add_tar_bytes(tf, "var/old/.wh..wh..opq", b"")
        _add_tar_bytes(tf, "var/old/fresh.txt", b"fresh\n")
    l2_gz = _gzip_bytes(l2_raw.getvalue())
    l2_diff_id = _sha256_digest(l2_raw.getvalue())
    l2_digest = _sha256_digest(l2_gz)

    config_obj = {
        "architecture": _oci_arch(),
        "os": "linux",
        "config": {
            "Entrypoint": ["/usr/bin/oci_guest_check"],
            "Cmd": ["default-arg"],
            "Env": [
                "PATH=/usr/local/bin:/usr/bin:/bin",
                "FROM_IMG=yes",
                "OVERRIDE_ME=from_img",
            ],
            "WorkingDir": "/app",
            "User": "appuser",
        },
        "rootfs": {
            "type": "layers",
            "diff_ids": [_sha256_digest(l0_raw.getvalue()), l1_diff_id, l2_diff_id],
        },
    }
    config_bytes = json.dumps(config_obj, sort_keys=True).encode("utf-8")
    config_digest = _sha256_digest(config_bytes)

    manifest_obj = {
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "config": {
            "mediaType": "application/vnd.oci.image.config.v1+json",
            "digest": config_digest,
            "size": len(config_bytes),
        },
        "layers": [
            {
                "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
                "digest": l0_digest,
                "size": len(l0_gz),
            },
            {
                "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
                "digest": l1_digest,
                "size": len(l1_gz),
            },
            {
                "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
                "digest": l2_digest,
                "size": len(l2_gz),
            },
        ],
    }
    manifest_bytes = json.dumps(manifest_obj, sort_keys=True).encode("utf-8")
    manifest_digest = _sha256_digest(manifest_bytes)

    index_obj = {
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.index.v1+json",
        "manifests": [
            {
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "digest": manifest_digest,
                "size": len(manifest_bytes),
                "platform": {"os": "linux", "architecture": _oci_arch()},
            }
        ],
    }
    index_bytes = json.dumps(index_obj, sort_keys=True).encode("utf-8")
    oci_layout = json.dumps({"imageLayoutVersion": "1.0.0"}).encode("utf-8")

    with tarfile.open(out_tar, mode="w") as tf:
        _add_tar_bytes(tf, "oci-layout", oci_layout)
        _add_tar_bytes(tf, "index.json", index_bytes)
        for digest, blob in (
            (manifest_digest, manifest_bytes),
            (config_digest, config_bytes),
            (l0_digest, l0_gz),
            (l1_digest, l1_gz),
            (l2_digest, l2_gz),
        ):
            hex_hash = digest.split(":", 1)[1]
            _add_tar_bytes(tf, f"blobs/sha256/{hex_hash}", blob)


def _run_cmd(cmd, *, env=None, cwd=None) -> subprocess.CompletedProcess:
    proc = subprocess.run(
        cmd,
        env=env,
        cwd=cwd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    if proc.returncode != 0:
        raise AssertionError(
            f"command failed (rc={proc.returncode}): {' '.join(cmd)}\n"
            f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
        )
    return proc


class OciAndComposeE2ETest(unittest.TestCase):
    def setUp(self) -> None:
        if shutil.which("mkfs.erofs") is None:
            self.skipTest("mkfs.erofs not on PATH")
        if not (os.environ.get("FALSIM_KERNEL") and os.environ.get("FALSIM_INITRD")):
            self.skipTest("FALSIM_KERNEL and FALSIM_INITRD must be set for E2E VM tests")
        self.falsim_bin = _find_falsim_bin()

    def test_offline_oci_archive_compose_cli_and_sdk_e2e(self) -> None:
        if platform.system() != "Linux":
            self.skipTest("static Linux C probe compilation requires a Linux host")
        cc = shutil.which("gcc") or shutil.which("cc")
        if cc is None:
            self.skipTest("no C compiler found to build static guest probe")

        with tempfile.TemporaryDirectory(prefix="falsim-oci-e2e-") as td:
            tmp = Path(td)
            home = tmp / "home"
            home.mkdir()
            env = os.environ.copy()
            env["FALSIM_HOME"] = str(home)
            env["FALSIM_OCI_OFFLINE"] = "1"
            env.pop("COMPOSE_PROFILES", None)

            # 1. Build static Linux guest probe and pack into 2-layer gzipped OCI archive.
            guest_bin = tmp / "oci_guest_check"
            _run_cmd([cc, "-static", "-O2", str(FIXTURES / "oci_guest_check.c"), "-o", str(guest_bin)])
            archive_path = tmp / "test-app.tar"
            _build_oci_archive(guest_bin, archive_path)

            # 2. Copy standalone Compose fixture + bind-mounted files with distinct modes.
            app_conf = tmp / "app.conf"
            app_conf.write_text("mode=sim\n", encoding="utf-8")
            os.chmod(app_conf, 0o644)
            run_sh = tmp / "run.sh"
            run_sh.write_text("#!/bin/sh\n", encoding="utf-8")
            os.chmod(run_sh, 0o755)
            secret_key = tmp / "secret.key"
            secret_key.write_text("secret\n", encoding="utf-8")
            os.chmod(secret_key, 0o600)
            compose_path = tmp / "docker-compose.yml"
            shutil.copyfile(FIXTURES / "oci_offline.compose.yml", compose_path)

            # 3. CLI: `from-compose` -> JSON file (profiled `optional_tool` excluded by default).
            converted_json = tmp / "converted.json"
            _run_cmd(
                [self.falsim_bin, "cluster", "from-compose", str(compose_path), "-o", str(converted_json)],
                env=env,
            )
            spec_obj = json.loads(converted_json.read_text(encoding="utf-8"))
            self.assertEqual(spec_obj["name"], "oci-e2e")
            self.assertEqual(len(spec_obj["nodes"]), 1)
            self.assertEqual(spec_obj["nodes"][0]["image"], "oci-archive:./test-app.tar")
            self.assertEqual(spec_obj["nodes"][0]["disk_mount"], "/data")
            self.assertEqual(spec_obj["nodes"][0]["disk_mib"], 16)
            self.assertEqual(spec_obj["nodes"][0]["aliases"], ["probe-host.local", "probe.alias"])
            self.assertEqual(spec_obj["nodes"][0]["extra_hosts"], ["peer.ext:10.0.0.99"])

            # 4. Pull the archive and verify the shared catalog preserves the original layer files.
            pull_out = _run_cmd(
                [self.falsim_bin, "cluster", "pull", str(compose_path), "--json"],
                env=env,
            )
            pulled = json.loads(pull_out.stdout)["images"]
            self.assertEqual(len(pulled), 1)
            erofs = Path(pulled[0]["erofs_path"])
            blobs = home / "blobs" / "sha256"
            self.assertEqual(erofs.parent, blobs)
            self.assertEqual(erofs.name, hashlib.sha256(erofs.read_bytes()).hexdigest())
            self.assertEqual({p.name for p in home.iterdir()}, {"blobs", "falsim.sqlite"})
            catalog = sqlite3.connect(f"file:{home / 'falsim.sqlite'}?mode=ro", uri=True)
            try:
                layer_ids = catalog.execute("SELECT blob_digest FROM layers ORDER BY ordinal").fetchall()
                self.assertEqual(len(layer_ids), 3)
                with tarfile.open(archive_path) as archive:
                    for (digest,) in layer_ids:
                        name = digest.removeprefix("sha256:")
                        original = archive.extractfile(f"blobs/sha256/{name}")
                        self.assertIsNotNone(original)
                        self.assertEqual((blobs / name).read_bytes(), original.read())
                self.assertEqual(len(list(blobs.iterdir())), 6)
                self.assertEqual(len(pulled[0]["layers"]), 2)
                base = Path(pulled[0]["layers"][0]["path"])
                self.assertNotEqual(base, erofs)
                self.assertEqual(base.name, hashlib.sha256(base.read_bytes()).hexdigest())
            finally:
                catalog.close()

            # 5. CLI: `run docker-compose.yml` directly + verify guest output & replay.
            run_out = _run_cmd(
                [self.falsim_bin, "cluster", "run", str(compose_path), "--json"],
                env=env,
            )
            manifest = json.loads(run_out.stdout)
            self.assertEqual(manifest["verdict"]["state"], "passed", f"manifest={manifest}")
            self.assertEqual(manifest["nodes"][0]["oci_digest"], pulled[0]["digest"])
            self.assertEqual(manifest["nodes"][0]["spec"]["layers"], pulled[0]["layers"])
            run_id = manifest["id"]

            logs_out = _run_cmd(
                [self.falsim_bin, "cluster", "logs", run_id, "--node", "probe"],
                env=env,
            )
            self.assertIn("ARG1=custom-arg", logs_out.stdout)
            self.assertIn("OCI_COMPOSE_OK uid=1000 gid=1000 cwd=/app", logs_out.stdout)
            logs_pos = _run_cmd(
                [self.falsim_bin, "cluster", "logs", run_id, "probe"],
                env=env,
            )
            self.assertEqual(logs_pos.stdout, logs_out.stdout)

            replay_out = _run_cmd(
                [self.falsim_bin, "cluster", "replay", run_id, "--machine", "every", "--json"],
                env=env,
            )
            replay = json.loads(replay_out.stdout)
            self.assertTrue(replay["identical"], f"replay diverged: {replay}")

            # 6. CLI: `explore docker-compose.yml` directly.
            explore_out = _run_cmd(
                [
                    self.falsim_bin,
                    "cluster",
                    "explore",
                    str(compose_path),
                    "--mode",
                    "flat",
                    "--branches",
                    "2",
                    "--warm-ms",
                    "0",
                    "-j",
                    "1",
                    "--json",
                ],
                env=env,
            )
            explore_report = json.loads(explore_out.stdout)
            self.assertEqual(explore_report["failed"], 0, f"explore failed: {explore_report}")
            self.assertEqual(explore_report["total_branches"], 2)
            self.assertEqual(explore_report["passed"], 2)

            # 7. Python SDK parity: from_compose(), pull(), add_node(image=...), start(), replay().
            old_home = os.environ.get("FALSIM_HOME")
            old_offline = os.environ.get("FALSIM_OCI_OFFLINE")
            os.environ["FALSIM_HOME"] = str(home)
            os.environ["FALSIM_OCI_OFFLINE"] = "1"
            try:
                async def _sdk_roundtrip() -> None:
                    async with Cluster(
                        "sdk-oci",
                        max_virtual_ms=8000,
                        stop_when="driver",
                        falsim_bin=self.falsim_bin,
                        dedicated=True,
                    ) as c:
                        conv = await c.from_compose(compose_path)
                        self.assertEqual(conv["spec"]["name"], "oci-e2e")
                        imgs = await c.pull(spec_path=compose_path)
                        self.assertEqual(len(imgs), 1)
                        self.assertEqual(imgs[0]["layers"], pulled[0]["layers"])
                        c.add_node(
                            "sdkprobe",
                            ["sdk-arg"],
                            role="driver",
                            image=f"oci-archive:{archive_path}",
                            env={
                                "OVERRIDE_ME": "from_compose",
                                "EXTRA_VAR": "ok",
                                "CHECK_BIND_CONF": "1",
                            },
                            files={
                                "/etc/app.conf": ("mode=sim\n", 0o444),
                                "/app/run.sh": ("#!/bin/sh\n", 0o755),
                                "/app/secret.key": {"contents": "secret\n", "mode": 0o600},
                            },
                            aliases=["probe-host.local", "probe.alias"],
                            extra_hosts=["peer.ext:10.0.0.99"],
                        )
                        await c.start()
                        await c.wait_exit(timeout_ms=8000)
                        res = await c.finish()
                        self.assertEqual(res["verdict"], "passed", f"sdk res={res}")
                        logs = "\n".join((await c.logs("sdkprobe"))["lines"])
                        self.assertIn("ARG1=sdk-arg", logs)
                        self.assertIn("OCI_COMPOSE_OK uid=1000 gid=1000 cwd=/app", logs)
                        rep = await c.replay(machine="every")
                        self.assertTrue(rep["identical"], f"sdk replay={rep}")

                asyncio.run(_sdk_roundtrip())
            finally:
                if old_home is None:
                    os.environ.pop("FALSIM_HOME", None)
                else:
                    os.environ["FALSIM_HOME"] = old_home
                if old_offline is None:
                    os.environ.pop("FALSIM_OCI_OFFLINE", None)
                else:
                    os.environ["FALSIM_OCI_OFFLINE"] = old_offline

    def test_live_docker_hub_alpine_compose_and_replay_e2e(self) -> None:
        if os.environ.get("FALSIM_OCI_LIVE_TESTS") != "1":
            self.skipTest("set FALSIM_OCI_LIVE_TESTS=1 to run live Docker Hub registry E2E test")

        with tempfile.TemporaryDirectory(prefix="falsim-oci-live-") as td:
            tmp = Path(td)
            home = tmp / "home"
            home.mkdir()
            env = os.environ.copy()
            env["FALSIM_HOME"] = str(home)
            env.pop("FALSIM_OCI_OFFLINE", None)

            (tmp / "greeting.txt").write_text("hello-from-compose\n", encoding="utf-8")
            shutil.copyfile(FIXTURES / "oci_alpine_server.sh", tmp / "server.sh")
            shutil.copyfile(FIXTURES / "oci_alpine_client.sh", tmp / "client.sh")
            compose_path = tmp / "docker-compose.yml"
            shutil.copyfile(FIXTURES / "oci_alpine_live.compose.yml", compose_path)

            # Pull from Docker Hub (no Docker daemon!).
            pull_out = _run_cmd(
                [self.falsim_bin, "cluster", "pull", str(compose_path), "--json"],
                env=env,
            )
            pulled = json.loads(pull_out.stdout)["images"]
            self.assertEqual(len(pulled), 2)
            self.assertEqual(pulled[0]["image_hash"], pulled[1]["image_hash"])

            # Run completely offline using the cached Docker Hub image!
            offline_env = env.copy()
            offline_env["FALSIM_OCI_OFFLINE"] = "1"
            run_out = _run_cmd(
                [self.falsim_bin, "cluster", "run", str(compose_path), "--json"],
                env=offline_env,
            )
            manifest = json.loads(run_out.stdout)
            self.assertEqual(manifest["verdict"]["state"], "passed", f"manifest={manifest}")
            run_id = manifest["id"]

            logs_out = _run_cmd(
                [self.falsim_bin, "cluster", "logs", run_id, "--node", "client"],
                env=offline_env,
            )
            self.assertIn("GOT:hello-from-compose", logs_out.stdout)

            replay_out = _run_cmd(
                [self.falsim_bin, "cluster", "replay", run_id, "--machine", "every", "--json"],
                env=offline_env,
            )
            replay = json.loads(replay_out.stdout)
            self.assertTrue(replay["identical"], f"live alpine replay diverged: {replay}")

    def test_live_docker_hub_valkey_compose_and_replay_e2e(self) -> None:
        if os.environ.get("FALSIM_OCI_LIVE_TESTS") != "1":
            self.skipTest("set FALSIM_OCI_LIVE_TESTS=1 to run live Docker Hub Valkey E2E test")

        with tempfile.TemporaryDirectory(prefix="falsim-oci-valkey-") as td:
            tmp = Path(td)
            home = tmp / "home"
            home.mkdir()
            env = os.environ.copy()
            env["FALSIM_HOME"] = str(home)
            env.pop("FALSIM_OCI_OFFLINE", None)

            shutil.copyfile(FIXTURES / "oci_valkey_client.sh", tmp / "valkey_client.sh")
            compose_path = tmp / "docker-compose.yml"
            shutil.copyfile(FIXTURES / "oci_valkey_live.compose.yml", compose_path)

            run_out = _run_cmd(
                [self.falsim_bin, "cluster", "run", str(compose_path), "--json"],
                env=env,
            )
            manifest = json.loads(run_out.stdout)
            self.assertEqual(manifest["verdict"]["state"], "passed", f"manifest={manifest}")
            run_id = manifest["id"]

            logs_out = _run_cmd(
                [self.falsim_bin, "cluster", "logs", run_id, "--node", "client"],
                env=env,
            )
            self.assertIn("VALKEY_OK", logs_out.stdout)

            replay_out = _run_cmd(
                [self.falsim_bin, "cluster", "replay", run_id, "--machine", "every", "--json"],
                env=env,
            )
            replay = json.loads(replay_out.stdout)
            self.assertTrue(replay["identical"], f"live valkey replay diverged: {replay}")

    def test_local_docker_image_and_dockerfile_workflows_e2e(self) -> None:
        """Hermetic E2E test of unprefixed local Docker images and Dockerfile builds
        across `falsim run`, `falsim check`, `falsim cluster` (Compose `build:`),
        and Python SDK `Cluster.add_node(build=...)`, using `mock_docker.py`."""
        if platform.system() != "Linux":
            self.skipTest("static Linux C probe compilation requires a Linux host")
        cc = shutil.which("gcc") or shutil.which("cc")
        if cc is None:
            self.skipTest("no C compiler found to build static guest probe")

        with tempfile.TemporaryDirectory(prefix="falsim-docker-e2e-") as td:
            tmp = Path(td)
            home = tmp / "home"
            home.mkdir()

            guest_bin = tmp / "oci_guest_check"
            _run_cmd([cc, "-static", "-O2", str(FIXTURES / "oci_guest_check.c"), "-o", str(guest_bin)])
            archive_path = tmp / "built-app.tar"
            _build_oci_archive(guest_bin, archive_path)

            arch = _oci_arch()
            wrong_arch = "amd64" if arch == "arm64" else "arm64"
            img_id = "sha256:" + ("a" * 64)
            wrong_id = "sha256:" + ("b" * 64)

            state_path = tmp / "mock-docker-state.json"
            log_path = tmp / "mock-docker-log.jsonl"
            state_path.write_text(
                json.dumps(
                    {
                        "images": {
                            "mylib": {
                                "id": img_id,
                                "os": "linux",
                                "arch": arch,
                                "archive": str(archive_path),
                            },
                            "wrongarch": {
                                "id": wrong_id,
                                "os": "linux",
                                "arch": wrong_arch,
                                "archive": str(archive_path),
                            },
                        },
                        "build": {
                            "image_id": img_id,
                            "os": "linux",
                            "arch": arch,
                            "archive": str(archive_path),
                            "expected_platform": f"linux/{arch}",
                            "require_load": True,
                        },
                    }
                ),
                encoding="utf-8",
            )

            env = os.environ.copy()
            env["FALSIM_HOME"] = str(home)
            env["FALSIM_OCI_OFFLINE"] = "1"
            env["FALSIM_DOCKER"] = str(FIXTURES / "mock_docker.py")
            env["MOCK_DOCKER_STATE"] = str(state_path)
            env["MOCK_DOCKER_LOG"] = str(log_path)
            env.pop("COMPOSE_PROFILES", None)

            # 1. `falsim run --image mylib` (unprefixed local Docker image!)
            run1 = _run_cmd(
                [
                    self.falsim_bin,
                    "run",
                    "--image",
                    "mylib",
                    "-e",
                    "OVERRIDE_ME=from_compose",
                    "-e",
                    "EXTRA_VAR=ok",
                    "--json",
                ],
                env=env,
            )
            run1_meta = json.loads(run1.stdout)
            self.assertEqual(run1_meta["verdict"]["state"], "passed", f"run1={run1_meta}")
            log1 = _run_cmd([self.falsim_bin, "log", run1_meta["id"]], env=env).stdout
            self.assertIn("ARG1=default-arg", log1)
            self.assertIn("OCI_COMPOSE_OK uid=1000 gid=1000 cwd=/app", log1)

            shown = _run_cmd([self.falsim_bin, "show", run1_meta["id"], "--json"], env=env)
            args = json.loads(shown.stdout)["commands"][0]["args"]
            self.assertEqual(args.count("--layer"), 2)
            replay_cmd = _run_cmd([self.falsim_bin, "run", "--json", *args[1:]], env=env)

            # Recording IDs include the entry point (--image versus --root).
            # The cluster ID covers the actual VM inputs in either recording.
            def simulation(meta):
                with sqlite3.connect(Path(meta["dir"]) / "falsim.sqlite") as db:
                    return json.loads(db.execute("SELECT manifest_json FROM session").fetchone()[0])

            original = simulation(run1_meta)
            self.assertEqual(original["nodes"][0]["oci_digest"], img_id)
            self.assertEqual(simulation(json.loads(replay_cmd.stdout))["id"], original["id"])

            # 2. Second run with CLI command override hits the cached EROFS without `docker save`.
            calls_before = [
                json.loads(line)["argv"]
                for line in log_path.read_text(encoding="utf-8").splitlines()
                if line.strip()
            ]
            save_count_before = sum(1 for c in calls_before if c and c[0] == "save")
            self.assertEqual(save_count_before, 1)

            run2 = _run_cmd(
                [
                    self.falsim_bin,
                    "run",
                    "--image",
                    "mylib",
                    "-e",
                    "OVERRIDE_ME=from_compose",
                    "-e",
                    "EXTRA_VAR=ok",
                    "--json",
                    "--",
                    "cli-override",
                ],
                env=env,
            )
            run2_meta = json.loads(run2.stdout)
            self.assertEqual(run2_meta["verdict"]["state"], "passed", f"run2={run2_meta}")
            log2 = _run_cmd([self.falsim_bin, "log", run2_meta["id"]], env=env).stdout
            self.assertIn("ARG1=cli-override", log2)

            calls_after = [
                json.loads(line)["argv"]
                for line in log_path.read_text(encoding="utf-8").splitlines()
                if line.strip()
            ]
            save_count_after = sum(1 for c in calls_after if c and c[0] == "save")
            self.assertEqual(save_count_after, 1, "cached image ID should skip docker save")

            # 3. `falsim check --image mylib` across schedules.
            chk = _run_cmd(
                [
                    self.falsim_bin,
                    "check",
                    "--image",
                    "mylib",
                    "--schedules",
                    "2",
                    "-e",
                    "OVERRIDE_ME=from_compose",
                    "-e",
                    "EXTRA_VAR=ok",
                    "--json",
                ],
                env=env,
            )
            chk_meta = json.loads(chk.stdout)
            self.assertEqual(len(chk_meta["schedules"]), 3)
            self.assertEqual(chk_meta["differing"], 0)

            # 4. Wrong-arch local image fails closed with a clear platform diagnostic.
            bad_proc = subprocess.run(
                [self.falsim_bin, "run", "--image", "wrongarch"],
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            self.assertNotEqual(bad_proc.returncode, 0)
            self.assertIn(f"linux/{wrong_arch}", bad_proc.stderr)
            self.assertIn(f"linux/{arch}", bad_proc.stderr)

            # 5. `falsim run --dockerfile Containerfile` builds with `--platform linux/<arch>`
            #    and exercises the `--load` retry fallback.
            ctx_dir = tmp / "myctx"
            ctx_dir.mkdir()
            cf = ctx_dir / "Containerfile"
            cf.write_text("FROM scratch\n", encoding="utf-8")

            df_run = _run_cmd(
                [
                    self.falsim_bin,
                    "run",
                    "--dockerfile",
                    str(cf),
                    "--target",
                    "test",
                    "--build-arg",
                    "BUILD_MODE=sim",
                    "-e",
                    "OVERRIDE_ME=from_compose",
                    "-e",
                    "EXTRA_VAR=ok",
                    "--json",
                ],
                env=env,
            )
            df_meta = json.loads(df_run.stdout)
            self.assertEqual(df_meta["verdict"]["state"], "passed", f"df_run={df_meta}")

            # Both entry points produce the same OCI image and guest command.
            # Either recording must still be addressable by the ID we returned.
            self.assertNotEqual(df_meta["id"], run1_meta["id"])
            for recording in (run1_meta, df_meta):
                self.assertEqual(
                    _run_cmd([self.falsim_bin, "log", recording["id"]], env=env).stdout,
                    log1,
                )

            all_calls = [
                json.loads(line)["argv"]
                for line in log_path.read_text(encoding="utf-8").splitlines()
                if line.strip()
            ]
            build_calls = [c for c in all_calls if c and c[0] == "build"]
            self.assertGreaterEqual(len(build_calls), 2, "expected --load retry after first build")
            self.assertIn("--load", build_calls[-1])
            self.assertIn(f"linux/{arch}", build_calls[-1])
            self.assertIn("--target", build_calls[-1])
            self.assertIn("BUILD_MODE=sim", build_calls[-1])

            # 6. Compose `build:` + `falsim cluster pull` + `run` + `replay --machine every`.
            app_conf = ctx_dir / "app.conf"
            app_conf.write_text("mode=sim\n", encoding="utf-8")
            os.chmod(app_conf, 0o644)
            run_sh = ctx_dir / "run.sh"
            run_sh.write_text("#!/bin/sh\n", encoding="utf-8")
            os.chmod(run_sh, 0o755)
            secret_key = ctx_dir / "secret.key"
            secret_key.write_text("secret\n", encoding="utf-8")
            os.chmod(secret_key, 0o600)
            compose_path = ctx_dir / "compose.yaml"
            shutil.copyfile(FIXTURES / "oci_build.compose.yml", compose_path)

            pull_out = _run_cmd(
                [self.falsim_bin, "cluster", "pull", str(compose_path), "--json"],
                env=env,
            )
            pulled = json.loads(pull_out.stdout)["images"]
            self.assertEqual(len(pulled), 1)
            self.assertEqual(pulled[0]["image"], "my-built-app:dev")

            crun_out = _run_cmd(
                [self.falsim_bin, "cluster", "run", str(compose_path), "--json"],
                env=env,
            )
            cmanifest = json.loads(crun_out.stdout)
            self.assertEqual(cmanifest["verdict"]["state"], "passed", f"cmanifest={cmanifest}")
            cid = cmanifest["id"]

            clogs = _run_cmd(
                [self.falsim_bin, "cluster", "logs", cid, "--node", "probe"],
                env=env,
            ).stdout
            self.assertIn("ARG1=custom-arg", clogs)
            self.assertIn("OCI_COMPOSE_OK uid=1000 gid=1000 cwd=/app", clogs)

            creplay = json.loads(
                _run_cmd(
                    [self.falsim_bin, "cluster", "replay", cid, "--machine", "every", "--json"],
                    env=env,
                ).stdout
            )
            self.assertTrue(creplay["identical"], f"compose build replay diverged: {creplay}")

            # 7. Python SDK `Cluster.add_node(..., build=...)` end-to-end.
            saved_env = {
                k: os.environ.get(k)
                for k in ("FALSIM_HOME", "FALSIM_OCI_OFFLINE", "FALSIM_DOCKER", "MOCK_DOCKER_STATE", "MOCK_DOCKER_LOG")
            }
            for k in saved_env:
                os.environ[k] = env[k]
            try:
                async def _sdk_build_roundtrip() -> None:
                    async with Cluster(
                        "sdk-build",
                        max_virtual_ms=8000,
                        stop_when="driver",
                        falsim_bin=self.falsim_bin,
                        dedicated=True,
                    ) as c:
                        c.add_node(
                            "sdkprobe",
                            ["sdk-build-arg"],
                            role="driver",
                            build={
                                "context": ctx_dir,
                                "dockerfile": "Containerfile",
                                "target": "test",
                                "args": {"BUILD_MODE": "sim"},
                            },
                            env={
                                "OVERRIDE_ME": "from_compose",
                                "EXTRA_VAR": "ok",
                            },
                        )
                        await c.start()
                        await c.wait_exit(timeout_ms=8000)
                        res = await c.finish()
                        self.assertEqual(res["verdict"], "passed", f"sdk build res={res}")
                        logs = "\n".join((await c.logs("sdkprobe"))["lines"])
                        self.assertIn("ARG1=sdk-build-arg", logs)
                        self.assertIn("OCI_COMPOSE_OK uid=1000 gid=1000 cwd=/app", logs)
                        rep = await c.replay(machine="every")
                        self.assertTrue(rep["identical"], f"sdk build replay={rep}")

                asyncio.run(_sdk_build_roundtrip())
            finally:
                for k, v in saved_env.items():
                    if v is None:
                        os.environ.pop(k, None)
                    else:
                        os.environ[k] = v


if __name__ == "__main__":
    unittest.main()
