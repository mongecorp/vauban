-- Whether the source of a finding a score rule refused states its CVSS base score; one it does not
-- is counted as 10.0. A denial by another rule, kept before this, or by an earlier release during
-- the rollout, is NULL.
ALTER TABLE denial ADD COLUMN score_stated boolean NULL;
