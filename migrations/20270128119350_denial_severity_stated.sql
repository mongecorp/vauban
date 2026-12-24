-- Whether the source of a refusing finding states its severity; one it does not is counted as
-- critical. A denial naming no finding, kept before this, or by an earlier release during the
-- rollout, is NULL.
ALTER TABLE denial ADD COLUMN severity_stated boolean NULL;
