-- Immutable VirtioFS metadata and content, shared by all forks in this entry.
-- Append blobs in rowid order. Only the small hash index needs random inserts.
CREATE TABLE source_objects (
    hash BLOB PRIMARY KEY NOT NULL CHECK (typeof(hash) = 'blob' AND length(hash) = 32),
    data BLOB NOT NULL CHECK (typeof(data) = 'blob')
);

-- Only locally prepared trees can resolve host paths. Neither table is exported.
CREATE TABLE source_paths (
    root BLOB NOT NULL CHECK (length(root) = 32),
    inode INTEGER NOT NULL,
    path BLOB NOT NULL,
    PRIMARY KEY (root, inode)
) WITHOUT ROWID;

-- One mutable pointer per live node, shared with its VMM worker.
CREATE TABLE source_heads (
    id INTEGER PRIMARY KEY,
    root BLOB NOT NULL REFERENCES source_objects(hash)
);
