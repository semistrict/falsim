-- Only whole, verified payloads live in blobs/sha256. The global catalog has
-- no dependency on any project's lifetime or chunk store.
CREATE TABLE blobs (
    digest TEXT PRIMARY KEY NOT NULL,
    byte_len INTEGER NOT NULL CHECK (byte_len >= 0),
    media_type TEXT NOT NULL,
    verified_at INTEGER NOT NULL,
    last_access INTEGER NOT NULL,
    evictable INTEGER NOT NULL CHECK (evictable IN (0, 1)),
    evicted_at INTEGER
) WITHOUT ROWID;
CREATE INDEX blobs_by_age ON blobs(last_access) WHERE evictable AND evicted_at IS NULL;

CREATE TABLE configs (
    digest TEXT PRIMARY KEY NOT NULL,
    body BLOB NOT NULL
) WITHOUT ROWID;

CREATE TABLE manifests (
    digest TEXT PRIMARY KEY NOT NULL,
    media_type TEXT NOT NULL,
    body BLOB NOT NULL,
    config_digest TEXT NOT NULL REFERENCES configs(digest)
) WITHOUT ROWID;

CREATE TABLE layers (
    manifest_digest TEXT NOT NULL REFERENCES manifests(digest),
    ordinal INTEGER NOT NULL CHECK (ordinal >= 0),
    blob_digest TEXT NOT NULL REFERENCES blobs(digest),
    media_type TEXT NOT NULL,
    PRIMARY KEY (manifest_digest, ordinal)
) WITHOUT ROWID;
CREATE INDEX layers_by_blob ON layers(blob_digest);

CREATE TABLE filesystems (
    arch TEXT NOT NULL,
    source_digest TEXT NOT NULL,
    manifest_digest TEXT NOT NULL REFERENCES manifests(digest),
    erofs_digest TEXT NOT NULL REFERENCES blobs(digest),
    image_hash TEXT NOT NULL,
    runtime_json TEXT NOT NULL,
    last_access INTEGER NOT NULL,
    lower_layers TEXT NOT NULL,
    stack_hash TEXT NOT NULL,
    PRIMARY KEY (arch, source_digest)
) WITHOUT ROWID;

CREATE TABLE erofs_parts (
    part_key TEXT PRIMARY KEY NOT NULL,
    erofs_digest TEXT NOT NULL REFERENCES blobs(digest),
    image_hash TEXT NOT NULL,
    summary BLOB NOT NULL
) WITHOUT ROWID;

CREATE TABLE registry_refs (
    arch TEXT NOT NULL,
    name TEXT NOT NULL,
    source_digest TEXT NOT NULL,
    PRIMARY KEY (arch, name),
    FOREIGN KEY (arch, source_digest) REFERENCES filesystems(arch, source_digest)
) WITHOUT ROWID;
