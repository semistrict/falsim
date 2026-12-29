-- Initial per-session / per-cluster / per-snapshot schema.
-- Large content-addressed chunks (> 4 KiB, plus 4 KiB guest RAM / ext4 disk
-- pages) live in the sibling local `chunks/` store alongside this database.

CREATE TABLE session (
    id            INTEGER PRIMARY KEY NOT NULL CHECK (id = 1),
    kind          TEXT NOT NULL CHECK (kind IN ('cluster', 'snapshot', 'session')),
    cluster_id    TEXT,
    name          TEXT,
    created       INTEGER,
    verdict_state TEXT,
    trace_hash    TEXT,
    manifest_json TEXT
);

CREATE TABLE snapshots (
    snap_id      INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL,
    parent_id    INTEGER REFERENCES snapshots(snap_id),
    kind         TEXT NOT NULL,
    label        TEXT,
    cluster_ns   INTEGER NOT NULL,
    cluster_step INTEGER NOT NULL,
    payload      BLOB NOT NULL
);

CREATE INDEX idx_snapshots_kind_step
    ON snapshots(kind, cluster_step, snap_id);

CREATE TABLE net_events (
    seq     INTEGER PRIMARY KEY NOT NULL,
    ns      INTEGER NOT NULL,
    payload BLOB NOT NULL
);

CREATE INDEX idx_net_events_ns
    ON net_events(ns, seq);

CREATE TABLE node_traces (
    node_idx INTEGER NOT NULL,
    seq      INTEGER NOT NULL,
    step     INTEGER NOT NULL,
    payload  BLOB NOT NULL,
    PRIMARY KEY (node_idx, seq)
) WITHOUT ROWID;

CREATE INDEX idx_node_traces_step
    ON node_traces(node_idx, step, seq);

CREATE TABLE blobs (
    blob_id     TEXT PRIMARY KEY NOT NULL,
    inline_data BLOB,
    chunk_hash  BLOB,
    byte_len    INTEGER NOT NULL
) WITHOUT ROWID;
