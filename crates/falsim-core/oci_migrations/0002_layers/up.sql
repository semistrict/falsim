-- The first device remains in filesystems. Lower devices follow in mount order.
-- NULL identifies a legacy conversion. Its blob stays pinned for replay.
ALTER TABLE filesystems ADD COLUMN lower_layers TEXT;
ALTER TABLE filesystems ADD COLUMN stack_hash TEXT;

CREATE TABLE erofs_parts (
    part_key TEXT PRIMARY KEY NOT NULL,
    erofs_digest TEXT NOT NULL REFERENCES blobs(digest),
    image_hash TEXT NOT NULL,
    summary BLOB NOT NULL
) WITHOUT ROWID;
