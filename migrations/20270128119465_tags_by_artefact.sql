-- no-transaction
-- An artefact's tags are found by the artefact, for every one a list shows. Built while pushes go on,
-- which no transaction allows: `migrate` refuses to start over an index left unfinished, so one that
-- exists here is whole.
CREATE INDEX CONCURRENTLY IF NOT EXISTS tag_by_artefact ON tag (artefact_id, repository_id);
