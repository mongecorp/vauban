-- When maintain examined a held image manifest for a missing composition, ingesting it again
-- when it had none; none while it never has, so each manifest is examined at most once.
ALTER TABLE manifest ADD COLUMN examined_at timestamptz NULL;
