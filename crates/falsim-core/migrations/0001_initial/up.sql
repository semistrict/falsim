-- Initial per-session / per-cluster / per-fork-tree schema.
-- Large content-addressed chunks (> 4 KiB, plus 4 KiB guest RAM / ext4 disk
-- pages) live in the sibling local `chunks/` store alongside this database.

CREATE TABLE session (
    id            INTEGER PRIMARY KEY NOT NULL CHECK (id = 1),
    kind          TEXT NOT NULL CHECK (kind IN ('cluster', 'snapshot', 'fork_tree')),
    cluster_id    TEXT,
    name          TEXT,
    created       INTEGER,
    verdict_state TEXT,
    trace_hash    TEXT,
    manifest_json TEXT
);

CREATE TABLE runs (
    run_id         TEXT PRIMARY KEY NOT NULL,
    parent_snap_id INTEGER REFERENCES snapshots(snap_id),
    name           TEXT NOT NULL,
    created        INTEGER NOT NULL,
    verdict_state  TEXT NOT NULL,
    trace_hash     TEXT,
    manifest_json  TEXT NOT NULL
) WITHOUT ROWID;

CREATE TABLE snapshots (
    snap_id      INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL,
    parent_id    INTEGER REFERENCES snapshots(snap_id),
    run_id       TEXT,
    kind         TEXT NOT NULL,
    label        TEXT,
    cluster_ns   INTEGER NOT NULL,
    cluster_step INTEGER NOT NULL,
    payload      BLOB NOT NULL
);

CREATE INDEX idx_snapshots_run_kind_step
    ON snapshots(run_id, kind, cluster_step, snap_id);

CREATE TABLE net_event_chunks (
    run_id    TEXT NOT NULL,
    chunk_idx INTEGER NOT NULL,
    start_ns  INTEGER NOT NULL,
    end_ns    INTEGER NOT NULL,
    payload   BLOB NOT NULL,
    PRIMARY KEY (run_id, chunk_idx)
) WITHOUT ROWID;

CREATE TABLE node_trace_chunks (
    run_id     TEXT NOT NULL,
    node_idx   INTEGER NOT NULL,
    chunk_idx  INTEGER NOT NULL,
    start_step INTEGER NOT NULL,
    end_step   INTEGER NOT NULL,
    payload    BLOB NOT NULL,
    PRIMARY KEY (run_id, node_idx, chunk_idx)
) WITHOUT ROWID;

CREATE INDEX idx_node_trace_chunks_step
    ON node_trace_chunks(run_id, node_idx, start_step, chunk_idx);

CREATE TABLE blobs (
    blob_id     TEXT PRIMARY KEY NOT NULL,
    inline_data BLOB,
    chunk_hash  BLOB,
    byte_len    INTEGER NOT NULL
) WITHOUT ROWID;
