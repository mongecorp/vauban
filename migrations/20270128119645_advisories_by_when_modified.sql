-- no-transaction
-- The advisories kept are read the last modified first, from the index alone. Built while syncs go
-- on, which no transaction allows: `migrate` refuses to start over an index left unfinished, so one
-- that exists here is whole.
CREATE INDEX CONCURRENTLY IF NOT EXISTS advisory_by_modified ON advisory (modified, feed, id);
