"""Guest storage worker for the declarative eBPF O_DIRECT example.

Writes aligned 4 KiB blocks to ``/data/store.bin`` on an ext4 VirtIO-blk disk
using ``O_DIRECT`` so writes bypass the Linux page cache:

- ``bug``: round 3 omits ``O_DIRECT`` (buffered write -> caught by Falsim eBPF).
- ``buggify``: uses ``buggify("buffered_fallback", 0.35)`` so guided exploration
  searches branches until one trips the buffered fallback.
- ``fix``: every open uses ``O_DIRECT`` (zero buffered writes).

Notice there is zero eBPF C code, zero clang, and zero guest BPF loader here:
Falsim compiles the declarative eBPF script in ``index.ts`` on the host and
attaches it in ``falsim-init`` before this script even starts.
"""

from __future__ import annotations

import mmap
import os
import sys
import time

sys.path.insert(0, "/build")
import cov  # noqa: E402 -- staged in /build by index.ts

BLOCK_SIZE = 4096
STORE_PATH = "/data/store.bin"


def emit_setup_complete() -> None:
    try:
        with open("/dev/falsim", "ab", buffering=0) as fh:
            fh.write(b'{"antithesis_setup":{"status":"complete"}}\n')
    except OSError:
        pass


def write_block(path: str, offset: int, buf: mmap.mmap, use_direct: bool) -> None:
    flags = os.O_CREAT | os.O_RDWR
    if use_direct:
        flags |= os.O_DIRECT
    fd = os.open(path, flags, 0o644)
    try:
        written = os.pwrite(fd, buf, offset)
        if written != BLOCK_SIZE:
            raise OSError(f"short write: {written} != {BLOCK_SIZE}")
        os.fsync(fd)
    finally:
        os.close(fd)


def main() -> int:
    mode = sys.argv[1] if len(sys.argv) > 1 else "bug"
    rounds = int(sys.argv[2]) if len(sys.argv) > 2 else 5

    # Signal warmup completion once the Python runtime is initialized.
    # falsim-init already attached the JIT-compiled eBPF hooks before spawn,
    # so every exploration snapshot rewind restores them with zero reload cost.
    emit_setup_complete()
    time.sleep(0.01)

    # mmap allocates a 4096-byte page-aligned buffer required by Linux O_DIRECT.
    buf = mmap.mmap(-1, BLOCK_SIZE)
    try:
        for r in range(1, rounds + 1):
            if mode == "bug":
                use_direct = r != 3
            elif mode == "buggify":
                use_direct = not cov.buggify("buffered_fallback", 0.35)
            else:
                use_direct = True

            fill_byte = (0x30 + r) & 0xFF
            buf.seek(0)
            buf.write(bytes([fill_byte]) * BLOCK_SIZE)

            # Userspace semantic state slot 0 pairs with kernel eBPF slot 24.
            cov.state_tag(0, r)
            write_block(STORE_PATH, (r - 1) * BLOCK_SIZE, buf, use_direct)
            time.sleep(0.005)
    finally:
        buf.close()

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
