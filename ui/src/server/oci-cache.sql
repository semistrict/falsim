SELECT r.name, f.arch, f.source_digest, f.erofs_digest, f.runtime_json, f.last_access,
       b.byte_len
FROM filesystems f
JOIN blobs b ON b.digest = f.erofs_digest
LEFT JOIN registry_refs r ON r.arch = f.arch AND r.source_digest = f.source_digest
WHERE b.evicted_at IS NULL
ORDER BY f.last_access DESC, r.name, f.arch, f.source_digest
