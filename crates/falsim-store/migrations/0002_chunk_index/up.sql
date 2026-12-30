CREATE TABLE packs (
    id INTEGER PRIMARY KEY NOT NULL CHECK (id BETWEEN 0 AND 4294967295),
    committed_size INTEGER NOT NULL CHECK (committed_size >= 0),
    created_at INTEGER NOT NULL DEFAULT (unixepoch()),
    sealed INTEGER NOT NULL CHECK (sealed IN (0, 1))
);

-- Up to 1024 consecutive zstd frames of the same original size per row.
-- Each entry is a 32-byte hash and a little-endian u32 compressed length.
CREATE TABLE chunks (
    pack_id INTEGER NOT NULL REFERENCES packs(id),
    offset INTEGER NOT NULL CHECK (offset >= 0),
    uncompressed_size INTEGER NOT NULL CHECK (uncompressed_size > 0),
    entries BLOB NOT NULL CHECK (typeof(entries) = 'blob' AND length(entries) BETWEEN 36 AND 36864 AND length(entries) % 36 = 0),
    checksum BLOB NOT NULL CHECK (typeof(checksum) = 'blob' AND length(checksum) = 32),
    PRIMARY KEY (pack_id, offset)
) WITHOUT ROWID;
