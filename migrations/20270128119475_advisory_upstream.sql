-- no-transaction
-- Finds every record that comes from an id, so a CVE answers the distributions' records, which name
-- it so. Read out of the record as kept, so none is imported again; built while syncs go on, which
-- no transaction allows: `migrate` refuses to start over an index left unfinished, so one that
-- exists here is whole.
CREATE INDEX CONCURRENTLY IF NOT EXISTS advisory_upstream
    ON advisory USING gin ((document -> 'upstream') jsonb_path_ops);
