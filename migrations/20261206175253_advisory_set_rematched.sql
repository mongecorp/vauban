-- When a committed advisory set's delta was matched across every artefact, and when each
-- advisory last changed: a set is matched again when an advisory changed in it
-- after its delta was read, as a sync that opened the set before its commit can still write.
ALTER TABLE advisory_set ADD COLUMN rematched_at timestamptz;
ALTER TABLE advisory ADD COLUMN changed_at timestamptz NOT NULL DEFAULT now();
