-- A replacement receives a new generation. Concurrent coordinators can
-- distinguish a repaired root from the version their workers rejected.
CREATE TABLE warm_roots (
    generation INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL,
    cache_key TEXT NOT NULL UNIQUE,
    observer BLOB NOT NULL,
    keyframe BLOB NOT NULL
);
