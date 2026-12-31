"""Build a small, offline Linux fixture using the system Python and a static C binary."""

import argparse
import re
import shutil
import subprocess
from pathlib import Path

source = Path(__file__).resolve().parent
parser = argparse.ArgumentParser()
parser.add_argument("directory", type=Path)
args = parser.parse_args()
case = args.directory.resolve()
case.mkdir(parents=True)
server = case / "server"
server.mkdir()
subprocess.run(
    ["cc", "-g", "-O0", "-static", "-no-pie", "-o", server / "ledger", "ledger.c"],
    check=True, cwd=source,
)
shutil.copy(source / "cluster.json", case)
shutil.copy(source / "plan.json", case)
shutil.copy(source / "client.py", case)
shutil.copy(source / "ledger.c", case)
python = Path("/usr/bin/python3")
version = python.resolve().name
driver = case / "driver"
driver.mkdir()
(driver / "usr" / "lib" / version / "lib-dynload").mkdir(parents=True)
shutil.copy(source / "client.py", driver)
stdlib = Path("/usr/lib") / version
paths = [python, *stdlib.glob("*.py"), *stdlib.glob("encodings/*.py")]
for name in ("collections", "re"):
    paths.extend((stdlib / name).glob("*.py"))
for name in ("_socket", "select", "math", "array"):
    paths.extend((stdlib / "lib-dynload").glob(name + ".*so"))
for exe in list(paths):
    if exe == python or exe.suffix == ".so":
        deps = subprocess.check_output(["ldd", exe], text=True)
        paths.extend(map(Path, re.findall(r"(/[^\s]+) \(", deps)))
for path in set(paths):
    dest = driver / path.relative_to("/")
    dest.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy(path, dest)
