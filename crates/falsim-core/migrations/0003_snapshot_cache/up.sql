CREATE TABLE snapshot_cache (
    kind TEXT NOT NULL CHECK (kind IN ('setup', 'fork')),
    cache_key TEXT NOT NULL CHECK (length(cache_key) > 0),
    snap_id INTEGER NOT NULL REFERENCES snapshots(snap_id),
    fork_request TEXT,
    CHECK ((kind = 'fork') = (fork_request IS NOT NULL)),
    PRIMARY KEY (kind, cache_key)
) WITHOUT ROWID;

CREATE INDEX idx_snapshot_cache_snapshot ON snapshot_cache(snap_id);
