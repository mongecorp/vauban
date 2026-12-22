-- When maintain last ingested a held image manifest again for composition; none while it never
-- has, so a manifest that never composes is ingested again at most once.
ALTER TABLE manifest ADD COLUMN ingested_again_at timestamptz NULL;
