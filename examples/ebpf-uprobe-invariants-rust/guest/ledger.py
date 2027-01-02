"""Unmodified SQLite ledger workload for cross-boundary uprobe + kernel eBPF invariants.

Commits transactions through Python's standard library ``sqlite3`` module,
which dynamically loads ``/usr/lib/libsqlite3.so.0`` against an ext4 disk at
``/data/ledger.db``:

- ``full``: ``PRAGMA synchronous = FULL`` (every commit flushes via ext4_sync_file).
- ``unsafe``: ``PRAGMA synchronous = OFF`` (commits skip fsync while still exiting 0).
- ``mixed``: creates the schema with ``synchronous = FULL``, then switches to
  ``synchronous = OFF`` before inserting rows (earlier sync must not mask later
  unsynced writes).

Zero Falsim SDK calls are present in this guest program: all probes, maps,
state slots, and durability assertions run in host-supplied eBPF attached
inside ``falsim-init``.
"""

from __future__ import annotations

import sqlite3
import sys

DB_PATH = "/data/ledger.db"


def main() -> int:
    mode = sys.argv[1] if len(sys.argv) > 1 else "full"
    rows = int(sys.argv[2]) if len(sys.argv) > 2 else 5

    conn = sqlite3.connect(DB_PATH)
    try:
        if mode == "unsafe":
            conn.execute("PRAGMA synchronous = OFF")
        else:
            conn.execute("PRAGMA synchronous = FULL")
        conn.execute(
            "CREATE TABLE IF NOT EXISTS entries (id INTEGER PRIMARY KEY, payload TEXT NOT NULL)"
        )
        conn.commit()
        if mode == "mixed":
            conn.execute("PRAGMA synchronous = OFF")
        for i in range(1, rows + 1):
            conn.execute(
                "INSERT INTO entries (id, payload) VALUES (?, ?)",
                (i, f"tx-{i:04d}"),
            )
            conn.commit()
    finally:
        conn.close()

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
