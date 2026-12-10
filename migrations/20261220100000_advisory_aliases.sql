-- Finds every record that aliases an id, so a CVE answers the GHSA and distribution records that
-- name it.
CREATE INDEX advisory_aliases ON advisory USING gin (aliases);
