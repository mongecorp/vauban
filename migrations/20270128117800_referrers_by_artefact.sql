-- no-transaction
-- What is attached to an image is told from the rest of a page without reading every referrer of its
-- repository. Built while pushes go on, which no transaction allows: `migrate` refuses to start over
-- an index left unfinished, so one that exists here is whole.
CREATE INDEX CONCURRENTLY IF NOT EXISTS referrer_by_artefact ON referrer (artefact_id, repository_id);
