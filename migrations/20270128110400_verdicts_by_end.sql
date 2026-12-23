-- no-transaction
-- The verdicts that end, found by when. Built while pulls go on, which no transaction allows:
-- `migrate` refuses to start over an index left unfinished, so one that exists here is whole.
CREATE INDEX CONCURRENTLY IF NOT EXISTS verdict_by_end ON verdict (valid_until) WHERE valid_until IS NOT NULL;
