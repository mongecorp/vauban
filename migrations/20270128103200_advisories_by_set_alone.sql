-- no-transaction
-- The index on the set and the change time starts with the set, so it answers for this one.
DROP INDEX CONCURRENTLY IF EXISTS advisory_changed_in_set;
