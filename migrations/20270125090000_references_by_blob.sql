-- no-transaction
-- What holds a blob is found by its digest, for every blob collected. Built while pushes go on, which
-- no transaction allows: `migrate` refuses to start over an index left unfinished, so one that
-- exists here is whole.
CREATE INDEX CONCURRENTLY IF NOT EXISTS manifest_reference_by_blob ON manifest_reference (blob_digest);
