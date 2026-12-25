-- no-transaction
-- Judging asks whether composition still owes a change of an SBOM's provenance: found by the
-- artefact its event names, however long the backlog. Built while events go on, which no
-- transaction allows: `migrate` refuses to start over an index left unfinished.
CREATE INDEX CONCURRENTLY IF NOT EXISTS outbox_artefact ON outbox (topic, (payload ->> 'artefact'));
