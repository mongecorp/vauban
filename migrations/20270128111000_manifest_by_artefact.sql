-- no-transaction
-- An image is found whatever the repository holding it without reading every image or asking every
-- repository. Built while pushes go on, which no transaction allows: `migrate` refuses to start over
-- an index left unfinished, so one that exists here is whole.
CREATE INDEX CONCURRENTLY IF NOT EXISTS manifest_by_artefact ON manifest (artefact_id);
