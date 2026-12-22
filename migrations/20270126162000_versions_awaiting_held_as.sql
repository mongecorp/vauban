-- no-transaction
-- The versions `maintain` has yet to publish as what they are held as are found without reading
-- every version. Built while publications go on, which no transaction allows: `migrate` refuses to
-- start over an index left unfinished, so one that exists here is whole.
CREATE INDEX CONCURRENTLY IF NOT EXISTS package_version_awaiting_held_as
    ON package_version (repository_id, package, version)
    WHERE held_as_published_at IS NULL;
