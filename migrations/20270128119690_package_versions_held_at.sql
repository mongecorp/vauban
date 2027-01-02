-- When a repository received a version: for a remote one, its download, and not the publication upstream
-- its age is counted from.
ALTER TABLE package_version ADD COLUMN held_at timestamptz NOT NULL DEFAULT now();

UPDATE package_version SET held_at = published_at;

-- A download kept no time before this: a remote's version takes the time its artefact was first held,
-- which the artefact's UUIDv7 begins with.
UPDATE package_version v
   SET held_at = to_timestamp(('x' || left(replace(a.id::text, '-', ''), 12))::bit(48)::bigint / 1000.0)
  FROM artefact a, repository r
 WHERE a.id = v.artefact_id AND r.id = v.repository_id AND r.upstream IS NOT NULL
   AND substr(a.id::text, 15, 1) = '7';
