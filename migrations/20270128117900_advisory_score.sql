-- The highest CVSS base score an advisory states, and its findings carry. An advisory kept before
-- this, or by an earlier release during the rollout, is NULL until `vauban maintain` scores it.
ALTER TABLE advisory ADD COLUMN score double precision NULL CHECK (score BETWEEN 0 AND 10);
ALTER TABLE finding ADD COLUMN score double precision NULL;

-- A scoring of the advisories kept before, requested here and answered by `vauban maintain`, which
-- has the findings rebuilt once it has scored any.
CREATE TABLE advisory_scoring (
    id           bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    requested_at timestamptz NOT NULL DEFAULT now(),
    scored_at    timestamptz NULL
);
INSERT INTO advisory_scoring DEFAULT VALUES;
