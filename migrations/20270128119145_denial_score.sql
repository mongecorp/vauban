-- The base score of the advisory behind a refusal. A denial kept before this, or by an earlier
-- release during the rollout, is NULL, as is one whose advisory states no score.
ALTER TABLE denial ADD COLUMN score double precision NULL;
