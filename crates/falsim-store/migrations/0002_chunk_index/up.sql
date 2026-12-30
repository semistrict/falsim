CREATE TABLE packs (
    id INTEGER PRIMARY KEY NOT NULL CHECK (id BETWEEN 0 AND 4294967295),
    committed_size INTEGER NOT NULL CHECK (committed_size >= 0),
    created_at INTEGER NOT NULL DEFAULT (unixepoch()),
    sealed INTEGER NOT NULL CHECK (sealed IN (0, 1))
);

-- Workers refresh the index in append order. Keep consecutive locations
-- together so a scan does not fetch one random table row per hash.
CREATE TABLE chunks (
    hash BLOB UNIQUE NOT NULL CHECK (typeof(hash) = 'blob' AND length(hash) = 32 AND hash != zeroblob(32)),
    pack_id INTEGER NOT NULL REFERENCES packs(id),
    offset INTEGER NOT NULL CHECK (offset >= 0),
    compressed_size INTEGER NOT NULL CHECK (compressed_size BETWEEN 1 AND 4294967295),
    uncompressed_size INTEGER NOT NULL CHECK (uncompressed_size > 0),
    compression INTEGER NOT NULL CHECK (compression = 1),
    PRIMARY KEY (pack_id, offset)
) WITHOUT ROWID;
