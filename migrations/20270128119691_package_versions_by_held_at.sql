-- no-transaction
-- The artefacts list reads package versions newest received first, a page at a time. Built while versions
-- are published, which no transaction allows: `migrate` refuses to start over an index left unfinished,
-- so one that exists here is whole.
CREATE INDEX CONCURRENTLY IF NOT EXISTS package_version_held_at ON package_version (held_at DESC);
