-- Whether the version behind a refusing finding could be compared with its advisory's range. A
-- denial naming no finding, kept before this, or by an earlier release during the rollout, is NULL.
ALTER TABLE denial ADD COLUMN version_compared boolean NULL;
