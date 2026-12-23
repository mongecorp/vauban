-- The highest CVSS base score an advisory states, and its findings carry. An advisory kept before
-- this, or by an earlier release during the rollout, is NULL until `vauban maintain` scores it.
ALTER TABLE advisory ADD COLUMN score double precision NULL CHECK (score BETWEEN 0 AND 10);
ALTER TABLE finding ADD COLUMN score double precision NULL;
