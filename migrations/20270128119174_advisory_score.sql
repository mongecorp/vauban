-- The highest CVSS base score an advisory states, and its findings carry, once it is scored: an
-- advisory scored that states none keeps no score. One kept before this, or by an earlier release
-- during the rollout, is not scored yet until `vauban maintain` scores it.
ALTER TABLE advisory ADD COLUMN is_scored boolean NOT NULL DEFAULT false;
ALTER TABLE advisory ADD COLUMN score double precision NULL CHECK (score BETWEEN 0 AND 10);
ALTER TABLE finding ADD COLUMN is_scored boolean NOT NULL DEFAULT false;
ALTER TABLE finding ADD COLUMN score double precision NULL;

-- A scoring of the advisories kept before, requested here and answered by `vauban maintain`, which
-- has the findings rebuilt when it changes what any of them carries.
CREATE TABLE advisory_scoring (
    id           bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    requested_at timestamptz NOT NULL DEFAULT now(),
    scored_at    timestamptz NULL
);
INSERT INTO advisory_scoring DEFAULT VALUES;
