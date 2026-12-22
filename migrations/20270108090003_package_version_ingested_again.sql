-- When maintain last ingested a held version again for composition; none while it never has, so
-- a version that never composes is ingested again at most once.
ALTER TABLE package_version ADD COLUMN ingested_again_at timestamptz NULL;
