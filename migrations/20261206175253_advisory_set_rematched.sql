-- When a committed advisory set's delta was matched across every artefact: a
-- commit left unmatched is matched by the next run.
ALTER TABLE advisory_set ADD COLUMN rematched_at timestamptz;
