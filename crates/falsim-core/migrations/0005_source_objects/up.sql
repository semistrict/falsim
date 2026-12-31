-- Shared by private node databases and portable snapshots. A NULL root
-- belongs to a writable delta. Only sealed rows can be parents.
CREATE TABLE source_branches (
    branch_id INTEGER PRIMARY KEY CHECK (branch_id > 0),
    root BLOB UNIQUE CHECK (length(root) = 32),
    parent BLOB CHECK (length(parent) = 32),
    bindings BLOB NOT NULL CHECK (length(bindings) = 32),
    next_inode INTEGER NOT NULL CHECK (next_inode BETWEEN 4 AND 4611686018427387904),
    checksum BLOB CHECK (length(checksum) = 32),
    CHECK ((root IS NULL) = (checksum IS NULL))
) STRICT;

CREATE TABLE source_objects (
    branch_id INTEGER NOT NULL REFERENCES source_branches ON DELETE CASCADE,
    blob_id INTEGER NOT NULL CHECK (blob_id > 0),
    checksum BLOB NOT NULL CHECK (length(checksum) = 32),
    data BLOB NOT NULL CHECK (length(data) BETWEEN 1 AND 65536),
    PRIMARY KEY (branch_id, blob_id)
) STRICT;

CREATE TABLE source_paths (
    root BLOB NOT NULL,
    inode INTEGER NOT NULL,
    path BLOB NOT NULL,
    PRIMARY KEY (root, inode)
) STRICT, WITHOUT ROWID;

CREATE TABLE source_heads (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    root BLOB NOT NULL CHECK (length(root) = 32),
    epoch INTEGER NOT NULL DEFAULT 0
) STRICT;

-- Private databases have one branch. Portable snapshots can hold many.
CREATE TABLE source_inodes (
    branch_id INTEGER NOT NULL REFERENCES source_branches ON DELETE CASCADE,
    inode INTEGER NOT NULL,
    mount INTEGER NOT NULL,
    read_only INTEGER NOT NULL CHECK (read_only IN (0, 1)),
    mode INTEGER NOT NULL,
    uid INTEGER NOT NULL,
    gid INTEGER NOT NULL,
    atime INTEGER NOT NULL,
    atime_ns INTEGER NOT NULL CHECK (atime_ns BETWEEN 0 AND 999999999),
    mtime INTEGER NOT NULL,
    mtime_ns INTEGER NOT NULL CHECK (mtime_ns BETWEEN 0 AND 999999999),
    ctime INTEGER NOT NULL,
    ctime_ns INTEGER NOT NULL CHECK (ctime_ns BETWEEN 0 AND 999999999),
    origin INTEGER,
    relative TEXT,
    captured BLOB CHECK (length(captured) = 32),
    size INTEGER NOT NULL CHECK (size >= 0),
    base INTEGER NOT NULL CHECK (base BETWEEN 0 AND size),
    observed INTEGER NOT NULL CHECK (observed IN (0, 1)),
    target BLOB,
    listed INTEGER NOT NULL CHECK (listed BETWEEN 0 AND 4611686018427387903),
    eof INTEGER NOT NULL CHECK (eof IN (0, 1)),
    PRIMARY KEY (branch_id, inode)
) STRICT, WITHOUT ROWID;

-- A NULL child records a negative lookup or hides an inherited name.
CREATE TABLE source_dirents (
    branch_id INTEGER NOT NULL REFERENCES source_branches ON DELETE CASCADE,
    parent INTEGER NOT NULL,
    name TEXT NOT NULL,
    child INTEGER,
    PRIMARY KEY (branch_id, parent, name)
) STRICT, WITHOUT ROWID;
CREATE INDEX source_cookies ON source_dirents(branch_id, parent, child);

CREATE TABLE source_listing (
    branch_id INTEGER NOT NULL REFERENCES source_branches ON DELETE CASCADE,
    parent INTEGER NOT NULL,
    cookie INTEGER NOT NULL,
    name TEXT NOT NULL,
    kind INTEGER NOT NULL CHECK (kind BETWEEN 0 AND 15),
    page_end INTEGER NOT NULL CHECK (page_end IN (0,1)),
    PRIMARY KEY (branch_id, parent, cookie),
    UNIQUE (branch_id, parent, name)
) STRICT, WITHOUT ROWID;

CREATE TABLE source_extents (
    branch_id INTEGER NOT NULL REFERENCES source_branches ON DELETE CASCADE,
    inode INTEGER NOT NULL,
    offset INTEGER NOT NULL CHECK (offset >= 0),
    blob_id INTEGER NOT NULL CHECK (blob_id > 0),
    blob_size INTEGER NOT NULL CHECK (blob_size BETWEEN 1 AND 65536),
    blob_offset INTEGER NOT NULL CHECK (blob_offset >= 0),
    length INTEGER NOT NULL CHECK (length > 0 AND length <= blob_size - blob_offset),
    PRIMARY KEY (branch_id, inode, offset)
) STRICT, WITHOUT ROWID;
CREATE INDEX source_content ON source_extents(branch_id,blob_id);

-- Truncation hides inherited pages even after a subsequent extension.
CREATE TABLE source_cuts (
    branch_id INTEGER NOT NULL REFERENCES source_branches ON DELETE CASCADE,
    inode INTEGER NOT NULL,
    stop INTEGER NOT NULL CHECK (stop >= 0),
    PRIMARY KEY (branch_id, inode)
) STRICT, WITHOUT ROWID;
