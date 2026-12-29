CREATE TABLE items (
    id INTEGER PRIMARY KEY,
    grp INTEGER NOT NULL,
    val INTEGER NOT NULL,
    tag TEXT NOT NULL
);

WITH RECURSIVE cnt(x) AS (
    SELECT 1
    UNION ALL
    SELECT x + 1 FROM cnt WHERE x < 40000
)
INSERT INTO items(id, grp, val, tag)
SELECT x, x % 97, (x * 2654435761) % 100000, 'tag-' || (x % 31)
FROM cnt;

CREATE INDEX idx_items_grp_val ON items(grp, val);

SELECT count(*), sum(val), max(val)
FROM items
WHERE grp BETWEEN 10 AND 50 AND val > 25000;
