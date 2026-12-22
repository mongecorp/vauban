-- no-transaction
-- Whether an advisory changed since its set was last matched is answered from the index alone. Built
-- while syncs go on, which no transaction allows: `migrate` refuses to start over an index left
-- unfinished, so one that exists here is whole.
CREATE INDEX CONCURRENTLY IF NOT EXISTS advisory_by_set_and_change ON advisory (changed_in_set, changed_at);
