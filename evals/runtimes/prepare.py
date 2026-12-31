"""Build three Linux roots from installed runtimes, retaining matching host symbols."""

import argparse
import json
import re
import shutil
import subprocess
from pathlib import Path

source = Path(__file__).resolve().parent
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("directory", type=Path)
parser.add_argument("runtimes", nargs="*", help="go, java or node")
options = parser.parse_args()
runtimes = options.runtimes or ["go", "java", "node"]
if set(runtimes) - {"go", "java", "node"} or len(set(runtimes)) != len(runtimes):
    parser.error("supply each of go, java and node at most once")
base = options.directory.resolve()
base.mkdir(parents=True)


def copy(root, path):
    dest = root / path.relative_to("/")
    if not dest.is_file():
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(path, dest)


def libraries(root, binary):
    deps = subprocess.check_output(["ldd", binary], text=True)
    elf = subprocess.check_output(["readelf", "-l", binary], text=True)
    loader = re.search(r"Requesting program interpreter: ([^\]]+)", elf)
    if loader:
        copy(root, Path(loader.group(1)))
    for path in re.findall(r"(/[^\s]+) \(", deps):
        copy(root, Path(path))


def prepare(runtime):
    case = base / runtime
    root = case / "root"
    root.mkdir(parents=True)
    if runtime == "go":
        binary = root / "ledger"
        subprocess.run(["go", "build", "-o", binary, source / "ledger.go"], check=True)
        command = ["/ledger"]
    elif runtime == "java":
        binary = Path(shutil.which("java")).resolve()
        jdk = binary.parent.parent
        for lib in ["libjava.so", "libjli.so", "libjimage.so", "server/libjvm.so"]:
            libraries(root, jdk / "lib" / lib)
        libraries(root, binary)
        for name in ["lib", "conf"]:
            shutil.copytree(
                jdk / name, root / (jdk / name).relative_to("/"),
                ignore=shutil.ignore_patterns("src.zip"), dirs_exist_ok=True,
            )
        copy(root, binary)
        subprocess.run(["javac", "-g", "-d", root, source / "Ledger.java"], check=True)
        command = [str(binary), "-Xmx64m", "-XX:ActiveProcessorCount=1", "-cp", "/", "Ledger"]
    else:
        binary = Path(shutil.which("node")).resolve()
        libraries(root, binary)
        copy(root, binary)
        shutil.copy(source / "ledger.js", root)
        command = [str(binary), "/ledger.js"]
    node = {"name": "ledger", "role": "driver", "root": "root", "command": command}
    spec = {"name": runtime, "nodes": [node], "max_virtual_ms": 30000}
    (case / "spec.json").write_text(json.dumps(spec))
    (case / "program").symlink_to(binary)


for language in runtimes:
    prepare(language)
