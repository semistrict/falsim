DELETE FROM registry_refs WHERE (arch, source_digest) IN (
    SELECT arch, source_digest FROM filesystems WHERE lower_layers <> '[]'
);
DELETE FROM filesystems WHERE lower_layers <> '[]';
ALTER TABLE filesystems DROP COLUMN lower_layers;
ALTER TABLE filesystems DROP COLUMN stack_hash;
DROP TABLE erofs_parts;
